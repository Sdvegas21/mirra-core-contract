"""Frozen v1 data schemas for the MIRRA core contract. Data only — no behavior.

These dataclasses are the wire/interface types shared across edges and components. They
name capabilities generically and carry NO private-brain concepts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class SignatureScheme(str, Enum):
    """Canonical signing schemes (resolves the Phase 0 three-way QSEAL ambiguity, G-15).

    HMAC_SHA256  — symmetric; same-owner portable memory (fast, no distributable key).
    ED25519      — asymmetric; cross-party distributable proofs (witnesses, seals).
    Every signed artifact declares its scheme so a verifier can dispatch correctly.
    """
    HMAC_SHA256 = "hmac-sha256"
    ED25519 = "ed25519"


class Decision(str, Enum):
    """Deterministic execution decision."""
    ALLOW = "allow"
    BLOCK = "block"
    ANNOTATE = "annotate"  # allow-with-conditions / step-up-required


@dataclass(frozen=True)
class AgentIdentity:
    """Who an agent is, stable across sessions — the Recognition pillar."""
    agent_id: str
    identity_pubkey: str          # Ed25519 public key (hex) that signs this agent's acts
    soulprint_digest: str         # cryptographic identity fingerprint
    created_at: str = ""          # ISO8601
    last_seen: str = ""           # ISO8601
    # Optional generic enrichment slot the private brain may populate (emotion/relationship
    # context) WITHOUT the contract naming any private concept.
    context: dict[str, Any] = field(default_factory=dict)


@dataclass
class Scroll:
    """One unit of portable, signed memory — the History pillar and the cross-edge seam.

    subject_id identifies WHO the memory is about (the relationship), enabling per-user
    differentiated behavior. content is plaintext (integrity, not confidentiality).
    """
    scroll_id: str
    agent_id: str
    subject_id: str
    content: Any
    qseal_signature: str = ""
    qseal_prev_signature: str = ""          # chain lineage
    qseal_scheme: str = SignatureScheme.HMAC_SHA256.value
    qseal_pubkey: Optional[str] = None      # present for ED25519 (distributable) scrolls
    created_at: str = ""


@dataclass
class ExecutionIntent:
    """A proposed privileged action to be authorized — the Provable-safety pillar.

    Structurally identical to MVAR's existing public ExecutionIntent so MVAR adopts it
    as-is (no rewrite).
    """
    request_id: str
    agent_id: str
    sink_type: str
    target: str
    arguments: dict[str, Any] = field(default_factory=dict)
    provenance: dict[str, Any] = field(default_factory=dict)  # {source, taint_level, source_chain}


@dataclass
class DecisionRecord:
    """The signed, verifiable outcome of an authorization — MVAR's existing output type."""
    request_id: str
    decision: str                 # Decision value
    reason_code: str
    policy_id: str
    engine: str
    witness_signature: str = ""
    witness_public_key: Optional[str] = None   # real Ed25519 pubkey → verifiable, not format-only
    witness_scheme: str = SignatureScheme.ED25519.value


@dataclass
class VerificationResult:
    """Result of verifying a signed artifact. `verified` reflects REAL crypto, never a proxy."""
    verified: bool
    scheme: Optional[str] = None
    reason: str = ""
