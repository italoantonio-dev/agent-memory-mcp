"""Identity and least-privilege policy for a synthetic individual-memory MVP."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol, Sequence


class AuthenticationError(PermissionError):
    pass


class AccessDenied(PermissionError):
    pass


def parse_time(value: str | datetime | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    return value.astimezone(timezone.utc)


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    subject_id: str
    expires_at: datetime
    issuer: str
    token_id: str
    scopes: tuple[str, ...] = ()


class IdentityProvider(Protocol):
    def authenticate(self, credential: str, now: str | datetime | None = None) -> AuthenticatedPrincipal: ...


class SyntheticIdentityProvider:
    """Test-only adapter; production must use a verified institutional IdP."""
    def __init__(self, credentials: dict[str, AuthenticatedPrincipal]):
        self._credentials = dict(credentials)

    def authenticate(self, credential: str, now: str | datetime | None = None) -> AuthenticatedPrincipal:
        if not isinstance(credential, str) or not credential:
            raise AuthenticationError("authenticated identity required")
        principal = self._credentials.get(credential)
        if principal is None or parse_time(now) >= principal.expires_at:
            raise AuthenticationError("credential missing, invalid, or expired")
        return principal


@dataclass(frozen=True)
class ACLGrant:
    resource_id: str
    subject_id: str
    action: str
    effect: str
    valid_from: datetime
    valid_until: datetime
    grantor_id: str
    revoked_at: datetime | None = None
    purpose: str = ""
    collaboration_ref: str | None = None


@dataclass(frozen=True)
class MemoryResource:
    resource_id: str
    owner_id: str
    space_type: str
    classification: str


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    reason_code: str


_ALLOWED_OWNER_ACTIONS = {"read", "create", "update"}
_BLOCKED_CLASSIFICATIONS = {"RESTRICTED", "SECRET_REFERENCE"}
_VALID_CLASSIFICATIONS = {"PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED", "SECRET_REFERENCE"}


def authorize(principal: AuthenticatedPrincipal, resource: MemoryResource,
              action: str, grants: Sequence[ACLGrant] = (),
              now: str | datetime | None = None) -> AuthorizationDecision:
    """Default-deny. Owners get only their individual specialized/learning space."""
    at = parse_time(now)
    if at >= principal.expires_at:
        return AuthorizationDecision(False, "identity_expired")
    if resource.classification not in _VALID_CLASSIFICATIONS:
        return AuthorizationDecision(False, "unknown_classification")
    active = [g for g in grants if g.resource_id == resource.resource_id
              and g.subject_id == principal.subject_id and g.action == action
              and g.grantor_id == resource.owner_id and bool(g.purpose.strip())
              and bool(g.collaboration_ref) and g.revoked_at is None
              and g.valid_from <= at < g.valid_until]
    if any(g.effect == "deny" for g in active):
        return AuthorizationDecision(False, "explicit_deny")
    if resource.classification in _BLOCKED_CLASSIFICATIONS:
        return AuthorizationDecision(False, "classification_restricted")
    if principal.subject_id == resource.owner_id:
        if resource.space_type in {"agent_specialized", "learning"} and action in _ALLOWED_OWNER_ACTIONS:
            return AuthorizationDecision(True, "individual_owner_scope")
        return AuthorizationDecision(False, "owner_action_or_space_out_of_scope")
    if any(g.effect == "allow" for g in active):
        return AuthorizationDecision(True, "explicit_active_item_grant")
    return AuthorizationDecision(False, "no_matching_grant")
