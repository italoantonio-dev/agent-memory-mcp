"""Server-side bearer credential registry. The registry stores hashes only."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from .auth import AuthenticatedPrincipal, AuthenticationError, parse_time


@dataclass(frozen=True)
class CredentialRecord:
    principal_id: str
    expires_at: datetime
    scopes: tuple[str, ...]


class CredentialRegistry:
    def __init__(self, path: str | Path):
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if raw.get("schema_version") != 1 or not isinstance(raw.get("credentials"), dict):
            raise ValueError("unsupported credentials registry")
        self._records: dict[str, CredentialRecord] = {}
        for fingerprint, entry in raw["credentials"].items():
            if len(fingerprint) != 64 or any(c not in "0123456789abcdef" for c in fingerprint):
                raise ValueError("credential key must be a lowercase sha256 hex digest")
            expires = datetime.fromisoformat(entry["expires_at"].replace("Z", "+00:00"))
            scopes = entry.get("scopes", [])
            if (expires.tzinfo is None or not isinstance(entry.get("principal_id"), str)
                    or not entry["principal_id"].strip()
                    or not isinstance(scopes, list)
                    or any(not isinstance(scope, str) or not scope for scope in scopes)):
                raise ValueError("credential principal, scopes, and timezone-aware expiry required")
            self._records[fingerprint] = CredentialRecord(
                entry["principal_id"], expires.astimezone(timezone.utc),
                tuple(scopes))

    @staticmethod
    def fingerprint(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def lookup(self, token: str, now: datetime | None = None) -> CredentialRecord | None:
        if not isinstance(token, str) or len(token) < 32:
            return None
        record = self._records.get(self.fingerprint(token))
        at = now or datetime.now(timezone.utc)
        return record if record and at < record.expires_at else None


class RegistryIdentityProvider:
    """Maps a verified bearer credential to its server-configured principal/scopes."""
    def __init__(self, registry: CredentialRegistry):
        self.registry = registry

    def authenticate(self, credential: str, now=None) -> AuthenticatedPrincipal:
        record = self.registry.lookup(credential, parse_time(now))
        if record is None:
            raise AuthenticationError("credential missing, invalid, or expired")
        return AuthenticatedPrincipal(record.principal_id, record.expires_at,
            "itavem-credential-registry", CredentialRegistry.fingerprint(credential),
            record.scopes)
