"""Freeze-guard for the v1 core contract. Runs with stdlib unittest (no deps).

If any of these fail, the contract's public shape changed — that is a BREAKING change and
requires a major version bump plus updating every implementer (MVAR, ClawSeal, EOS).
"""

import unittest

import mirra_core_contract as c


class TestContractFrozenV1(unittest.TestCase):
    def test_version(self):
        self.assertEqual(c.CONTRACT_VERSION, "v1")

    def test_exports_present(self):
        for name in [
            "AgentIdentity", "Scroll", "ExecutionIntent", "DecisionRecord",
            "Decision", "VerificationResult", "SignatureScheme",
            "IdentityResolver", "MemoryStore", "ExecutionAuthorizer", "CapabilityProvider",
        ]:
            self.assertTrue(hasattr(c, name), f"missing contract export: {name}")

    def test_signature_schemes(self):
        self.assertEqual(c.SignatureScheme.HMAC_SHA256.value, "hmac-sha256")
        self.assertEqual(c.SignatureScheme.ED25519.value, "ed25519")

    def test_decision_values(self):
        self.assertEqual({d.value for d in c.Decision}, {"allow", "block", "annotate"})

    def test_agent_identity_fields(self):
        ai = c.AgentIdentity(agent_id="a", identity_pubkey="p", soulprint_digest="s")
        for f in ("agent_id", "identity_pubkey", "soulprint_digest", "created_at", "last_seen", "context"):
            self.assertTrue(hasattr(ai, f))

    def test_scroll_fields(self):
        s = c.Scroll(scroll_id="1", agent_id="a", subject_id="jack", content={"x": 1})
        for f in ("scroll_id", "agent_id", "subject_id", "content",
                  "qseal_signature", "qseal_prev_signature", "qseal_scheme", "qseal_pubkey"):
            self.assertTrue(hasattr(s, f))

    def test_decision_record_carries_verifiable_witness(self):
        dr = c.DecisionRecord(request_id="r", decision="block", reason_code="X",
                              policy_id="p", engine="e")
        # witness_public_key must exist so verification can be REAL, not format-only.
        self.assertTrue(hasattr(dr, "witness_public_key"))
        self.assertTrue(hasattr(dr, "witness_scheme"))

    def test_interfaces_are_runtime_checkable_protocols(self):
        # A trivial object implementing the shape should satisfy isinstance.
        class _Mem:
            def remember(self, agent_id, subject_id, content): ...
            def recall(self, agent_id, subject_id, query=None): ...
            def verify(self, scroll): ...
        self.assertIsInstance(_Mem(), c.MemoryStore)

    def test_contract_names_no_private_brain_concepts(self):
        # The contract must stay generic (public/private boundary). Guard against leaks.
        import mirra_core_contract.schemas as sch
        import mirra_core_contract.interfaces as iface
        forbidden = ["PAD", "archetype", "entry_500", "entry500", "soulprint_pad", "eos_"]  # boundary-policy-ok: this list NAMES the banned terms to enforce the ban
        for mod in (sch, iface):
            src = open(mod.__file__, encoding="utf-8").read().lower()
            for term in forbidden:
                self.assertNotIn(term.lower(), src, f"private concept '{term}' leaked into contract {mod.__name__}")


if __name__ == "__main__":
    unittest.main()
