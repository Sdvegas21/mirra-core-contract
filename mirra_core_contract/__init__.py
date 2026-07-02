"""mirra-core-contract — the frozen v1 interface for the MIRRA agent platform.

This package contains ONLY interfaces, schemas, and enums — NO logic. It is the single
shared vocabulary that every edge (SDK, gateway, on-device) speaks and every core
component (enforcement, memory, identity/emotion/cognition) implements.

Design rules baked into the contract (see EVAL/04_TARGET_ARCHITECTURE.md):
  - Fail-closed everywhere: absence/failure means deny/reject, never silent degradation.
  - Verification is always real cryptography, never a proxy (existence / chain-length).
  - Signing keys are never stored in a repo; only public keys are distributable.
  - PUBLIC/PRIVATE boundary: this package names capabilities GENERICALLY and must never
    reference private identity-brain internals. Public packages depend on the
    CapabilityProvider *interface*; the private brain implements it and is injected at
    runtime. (This rule statement is exempt from the boundary scanner.)  # boundary-policy-ok

Version: v1 (frozen 2026-07). Do not make breaking changes without a major bump.
"""

from .schemas import (
    AgentIdentity,
    Scroll,
    ExecutionIntent,
    DecisionRecord,
    Decision,
    VerificationResult,
    SignatureScheme,
)
from .interfaces import (
    IdentityResolver,
    MemoryStore,
    ExecutionAuthorizer,
    CapabilityProvider,
)

CONTRACT_VERSION = "v1"

__all__ = [
    "CONTRACT_VERSION",
    # schemas
    "AgentIdentity",
    "Scroll",
    "ExecutionIntent",
    "DecisionRecord",
    "Decision",
    "VerificationResult",
    "SignatureScheme",
    # interfaces
    "IdentityResolver",
    "MemoryStore",
    "ExecutionAuthorizer",
    "CapabilityProvider",
]
