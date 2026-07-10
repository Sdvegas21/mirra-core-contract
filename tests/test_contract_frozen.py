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


# ---------------------------------------------------------------------------
# Exact-shape freeze guard (plan of record: EVAL/08 Phase 2a).
#
# The checks above are presence-only (hasattr / member-present): they catch
# removals and renames but silently PASS additions — and a contract is not
# frozen until additive changes fail too (quiet optional fields are how a
# frozen contract erodes).
#
# Committed red-first: at the commit introducing this section, the
# freeze_check_* helpers are a faithful extraction of the presence-only
# semantics, and the tamper-control tests FAIL — recording in git history that
# the old guard accepts additive tampering. The next commit flips the helpers
# to exact set-equality, turning the controls green. The controls then run on
# every test pass as a permanent, reproducible positive control.
# ---------------------------------------------------------------------------

import dataclasses
from enum import Enum

EXPECTED_FIELDS = {
    "AgentIdentity": {
        "agent_id", "identity_pubkey", "soulprint_digest",
        "created_at", "last_seen", "context",
    },
    "Scroll": {
        "scroll_id", "agent_id", "subject_id", "content",
        "qseal_signature", "qseal_prev_signature", "qseal_scheme",
        "qseal_pubkey", "created_at",
    },
    "ExecutionIntent": {
        "request_id", "agent_id", "sink_type", "target",
        "arguments", "provenance",
    },
    "DecisionRecord": {
        "request_id", "decision", "reason_code", "policy_id", "engine",
        "witness_signature", "witness_public_key", "witness_scheme",
    },
    "VerificationResult": {"verified", "scheme", "reason"},
}

EXPECTED_ENUM_VALUES = {
    "SignatureScheme": {"hmac-sha256", "ed25519"},
    "Decision": {"allow", "block", "annotate"},
}

EXPECTED_EXPORTS = {
    "CONTRACT_VERSION",
    "AgentIdentity", "Scroll", "ExecutionIntent", "DecisionRecord",
    "Decision", "VerificationResult", "SignatureScheme",
    "IdentityResolver", "MemoryStore", "ExecutionAuthorizer", "CapabilityProvider",
}


def freeze_check_dataclass(cls, expected_names):
    """Exact set-equality: a removed OR added field is a contract break."""
    actual = {f.name for f in dataclasses.fields(cls)}
    if actual != expected_names:
        raise AssertionError(
            f"{cls.__name__}: frozen field set changed — "
            f"missing: {sorted(expected_names - actual)}, added: {sorted(actual - expected_names)}"
        )


def freeze_check_enum(enum_cls, expected_values):
    """Exact set-equality: a removed OR added enum value is a contract break."""
    actual = {member.value for member in enum_cls}
    if actual != expected_values:
        raise AssertionError(
            f"{enum_cls.__name__}: frozen enum values changed — "
            f"missing: {sorted(expected_values - actual)}, added: {sorted(actual - expected_values)}"
        )


def freeze_check_exports(export_names, expected_names):
    """Exact set-equality: a removed OR added export is a contract break."""
    actual = set(export_names)
    if actual != expected_names:
        raise AssertionError(
            f"frozen exports changed — "
            f"missing: {sorted(expected_names - actual)}, added: {sorted(actual - expected_names)}"
        )


def _tampered_dataclass(base):
    """A structurally faithful variant of `base` carrying ONE smuggled extra field."""
    return dataclasses.make_dataclass(
        "Tampered" + base.__name__,
        [("smuggled_extra", str, dataclasses.field(default=""))],
        bases=(base,),
        frozen=base.__dataclass_params__.frozen,
    )


class TestContractExactShapeV1(unittest.TestCase):
    """The frozen v1 shape, asserted exactly — additions fail, not just removals."""

    def test_dataclass_field_sets(self):
        for name, expected in EXPECTED_FIELDS.items():
            with self.subTest(cls=name):
                freeze_check_dataclass(getattr(c, name), expected)

    def test_enum_value_sets(self):
        for name, expected in EXPECTED_ENUM_VALUES.items():
            with self.subTest(enum=name):
                freeze_check_enum(getattr(c, name), expected)

    def test_export_set(self):
        freeze_check_exports(c.__all__, EXPECTED_EXPORTS)


class TestFreezeGuardRejectsAdditions(unittest.TestCase):
    """Reproducible positive control: the guard must REJECT additive tampering.

    Red against the presence-only guard; green once the guard asserts exact
    set-equality. Runs forever after, proving the guard can still fail.
    """

    def test_added_dataclass_field_is_rejected(self):
        for name, expected in EXPECTED_FIELDS.items():
            with self.subTest(cls=name):
                tampered = _tampered_dataclass(getattr(c, name))
                with self.assertRaises(AssertionError, msg=f"{name}: additive field NOT rejected"):
                    freeze_check_dataclass(tampered, expected)

    def test_added_enum_member_is_rejected(self):
        for name, expected in EXPECTED_ENUM_VALUES.items():
            with self.subTest(enum=name):
                members = {m.name: m.value for m in getattr(c, name)}
                members["SMUGGLED"] = "smuggled-value"
                tampered = Enum("Tampered" + name, members)
                with self.assertRaises(AssertionError, msg=f"{name}: additive member NOT rejected"):
                    freeze_check_enum(tampered, expected)

    def test_added_export_is_rejected(self):
        tampered_exports = list(c.__all__) + ["SmuggledExport"]
        with self.assertRaises(AssertionError, msg="additive export NOT rejected"):
            freeze_check_exports(tampered_exports, EXPECTED_EXPORTS)


if __name__ == "__main__":
    unittest.main()
