# The Signed Scroll Format (v1)

**A portable, self-verifying unit of AI agent memory.** A scroll is one memory —
what an agent knows about a relationship — carried as a signed artifact that
verifies identically in a Python wrapper, a hosted service, or on a device. If
JWT is a signed claim about a session, a scroll is a signed claim about a memory.

This document specifies the format so that **any framework can emit and verify a
scroll** — not just this SDK. The goal is interop, not lock-in: a memory written
by a LangChain agent should verify unchanged when read by a LlamaIndex agent, an
OpenAI Agents session, a CrewAI crew, or a device that has never seen the writer.

Status: **frozen v1.** The wire fields below do not change without a major
version bump. Reference implementation: `mirra-core-contract` (schema),
`clawseal` / `mirra-sdk` (sign + verify).

---

## 1. The wire format

A scroll is a JSON (or YAML) object. These fields are the contract:

| Field | Type | Meaning |
|---|---|---|
| `scroll_id` | string | Unique id for this memory |
| `agent_id` | string | The agent that authored the memory |
| `subject_id` | string | Who the memory is *about* (the relationship / person) |
| `content` | string | The memory itself. Plaintext — integrity, not confidentiality |
| `qseal_signature` | string | The signature over the canonical payload (base64 for HMAC, hex for Ed25519) |
| `qseal_scheme` | string | `hmac-sha256` or `ed25519` — the verifier dispatches on this |
| `qseal_prev_signature` | string | Optional. Hash of the previous scroll's signature (chain lineage) |
| `qseal_pubkey` | string \| null | Present for `ed25519` scrolls: the public key that verifies the signature |
| `created_at` | string | ISO-8601 timestamp |

A minimal scroll:

```json
{
  "scroll_id": "MEM_20260705_a1b2c3d4",
  "agent_id": "agent-fe1383721272f824",
  "subject_id": "alice",
  "content": "alice prefers direct feedback on drafts",
  "qseal_scheme": "hmac-sha256",
  "qseal_signature": "3K+V1MC5li2GtAygWSZadpRQOlEK3VN+1ZGZxQ6Rqwo=",
  "created_at": "2026-07-05T14:00:00+00:00"
}
```

## 2. The two schemes, and why

A scroll declares its scheme so a verifier knows how to check it:

- **`hmac-sha256`** — symmetric. Fast, no distributable key. Use when the same
  owner writes and reads the memory (a user's own agent, one tenant's store).
  The signature is `base64(HMAC-SHA256(secret, canonical_payload))`.
- **`ed25519`** — asymmetric. The scroll carries `qseal_pubkey`; anyone can
  verify without a shared secret. Use for cross-party, distributable proofs (a
  memory that travels between organizations, or a device recognizing a person it
  never enrolled). The signature is `hex(Ed25519.sign(private_key, canonical_payload))`.

This split is what makes memory portable *and* private-by-default: your own
memories can be fast symmetric scrolls; the ones you choose to make portable
across trust boundaries are Ed25519 with a verifiable public key.

## 3. The canonical payload (how to sign / verify)

Both schemes sign the **same canonical bytes**: a JSON serialization of the
scroll with the QSEAL fields removed, sorted keys, no insignificant whitespace.

```
EXCLUDED = {qseal_signature, qseal_verified, qseal_meta_hash, qseal_prev_signature}
canonical = json.dumps({k: v for k, v in scroll.items() if k not in EXCLUDED},
                       sort_keys=True, ensure_ascii=False)
```

- **HMAC:** `signature = base64(HMAC-SHA256(secret, canonical.encode("utf-8")))`
- **Ed25519:** `signature = hex(private_key.sign(canonical.encode("utf-8")))`,
  and `qseal_pubkey = hex(public_key_raw_bytes)`.

Verification recomputes `canonical` and checks the signature with a
constant-time comparison (HMAC) or the public key (Ed25519). **Verification is
always real cryptography** — never "the record exists" or "the chain is
non-empty." Any implementation that reports `verified: true` without a real
signature check is not conformant.

## 4. Verify-on-read, fail-closed (the non-negotiable rule)

A conformant reader **verifies every scroll on read and drops the ones that
fail.** Editing one byte of `content` changes the canonical payload, so the
signature no longer matches, so the scroll is excluded from recall — silently to
the caller, who only ever receives verified memories. There is no "trust it
anyway" path. No secret / no key → refuse to sign or verify, never a default.

This is the property that makes signed memory safe to carry something as
sensitive as a relationship history: a tampered memory cannot masquerade as real.

## 5. Chains (optional lineage)

`qseal_prev_signature` links a scroll to its predecessor
(`sha256(prev.qseal_signature)[:16]`), forming an append-only chain per subject.
A broken link is detectable. Chains are optional — a single scroll verifies on
its own — but they let a reader confirm a relationship history hasn't been
reordered or had entries removed.

## 6. Reference verifier (30 lines, no framework)

```python
import base64, hashlib, hmac, json

EXCLUDED = {"qseal_signature", "qseal_verified", "qseal_meta_hash", "qseal_prev_signature"}

def canonical(scroll: dict) -> bytes:
    payload = {k: v for k, v in scroll.items() if k not in EXCLUDED}
    return json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")

def verify_scroll(scroll: dict, *, hmac_secret: str | None = None) -> bool:
    scheme = scroll.get("qseal_scheme", "hmac-sha256")
    sig = scroll.get("qseal_signature", "")
    if not sig:
        return False
    if scheme == "hmac-sha256":
        if not hmac_secret:
            return False  # fail-closed: no secret, no trust
        expected = base64.b64encode(
            hmac.new(hmac_secret.encode(), canonical(scroll), hashlib.sha256).digest()
        ).decode()
        return hmac.compare_digest(sig, expected)
    if scheme == "ed25519":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
        pub_hex = scroll.get("qseal_pubkey")
        if not pub_hex:
            return False
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
                bytes.fromhex(sig), canonical(scroll))
            return True
        except (InvalidSignature, ValueError):
            return False
    return False  # unknown scheme -> not verified
```

That is the entire trust check. Any language with HMAC-SHA256 and Ed25519 can
implement it; a scroll is not tied to Python.

## 7. Who already emits and verifies scrolls

The reference SDK (`mirra-sdk`, on PyPI) writes and verifies scrolls through
four framework adapters — the same format across all of them:

| Framework | Memory surface | Emits scrolls |
|---|---|---|
| LangChain | `MirraChatMessageHistory` (BaseChatMessageHistory) | ✅ |
| LlamaIndex | `MirraLlamaIndexMemory` (put/get/get_all) | ✅ |
| OpenAI Agents | `MirraSession` (SessionABC) | ✅ |
| CrewAI | `wrap_agent` / `protect_tool` | ✅ |

Because they all speak this format, a memory written under one framework
verifies unchanged under another — and a scroll signed on a device
(`mirra_device`, stdlib-only) verifies on the server. That cross-edge, cross-
framework portability *is* the format's reason to exist.

## 8. Conformance

An implementation is scroll-v1 conformant if it:

1. Serializes the canonical payload exactly as §3 (excluded fields, sorted keys).
2. Signs with `hmac-sha256` or `ed25519` per §2.
3. Verifies with **real** cryptography and **fails closed** per §4.
4. Preserves the §1 wire fields on round-trip.

Emitting a scroll another conformant implementation can verify — and verifying
one another implementation emitted — is the whole bar. Everything else (storage,
transport, indexing) is an implementation choice.

---

*Part of the frozen `mirra-core-contract` v1. The format is the standard; the
SDK is one implementation of it. Proposals to extend v1 go through a major
version bump so existing scrolls never stop verifying.*
