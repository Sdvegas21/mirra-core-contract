"""Frozen v1 interfaces (Protocols) for the MIRRA core contract. No implementations.

Every core component implements one or more of these; every edge depends only on them.
Uses typing.Protocol so implementers need not inherit — they just match the shape.
"""

from __future__ import annotations

from typing import Any, List, Optional, Protocol, runtime_checkable

from .schemas import (
    AgentIdentity,
    DecisionRecord,
    ExecutionIntent,
    Scroll,
    VerificationResult,
)


@runtime_checkable
class IdentityResolver(Protocol):
    """Resolve a principal to a stable cross-session identity (Recognition)."""

    def resolve_identity(self, principal: Any) -> AgentIdentity:
        """Return the AgentIdentity for a principal; create-on-first-seen is allowed."""
        ...


@runtime_checkable
class MemoryStore(Protocol):
    """Portable signed memory (History). recall() MUST verify on read and fail closed."""

    def remember(self, agent_id: str, subject_id: str, content: Any) -> Scroll:
        """Sign and persist a memory. Signing fails closed if no secret/key is available."""
        ...

    def recall(self, agent_id: str, subject_id: str, query: Optional[str] = None) -> List[Scroll]:
        """Return only scrolls whose signatures verify. Tampered scrolls are excluded."""
        ...

    def verify(self, scroll: Scroll) -> VerificationResult:
        """Real cryptographic verification of a scroll (never existence/chain-length)."""
        ...


@runtime_checkable
class ExecutionAuthorizer(Protocol):
    """Permissioned execution (Provable-safety). Deterministic; fails closed."""

    def authorize(self, intent: ExecutionIntent, identity: AgentIdentity) -> DecisionRecord:
        """Return a signed, verifiable decision. When the engine is unavailable → BLOCK."""
        ...


@runtime_checkable
class CapabilityProvider(Protocol):
    """Optional runtime-injected provider (how the PRIVATE identity brain plugs in).

    The contract names these capabilities GENERICALLY — it never references private
    concepts. If no provider is registered, the core runs enforcement + memory only
    (public-only mode). Implementers live in the private repo and are injected at runtime.
    """

    def enrich_identity(self, identity: AgentIdentity) -> AgentIdentity:
        """Return the identity augmented with generic context (may be a no-op)."""
        ...

    def verify_epistemic(self, intent: ExecutionIntent) -> float:
        """Return an epistemic confidence in [0.0, 1.0] for the intent (0.0 if unknown)."""
        ...
