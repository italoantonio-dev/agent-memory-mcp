"""Authenticated FastMCP HTTP server. No agent identity is a tool argument."""
from __future__ import annotations

import asyncio
import os
import atexit
from pathlib import Path
from typing import Any

from fastmcp import FastMCP
from fastmcp.server.auth import AccessToken, TokenVerifier
from fastmcp.server.dependencies import get_access_token
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
from starlette.requests import Request
from starlette.responses import JSONResponse

from .credentials import CredentialRegistry, RegistryIdentityProvider
from .repository import PostgresMemoryRepository
from .service import MemoryService


def read_secret(env_name: str, file_env_name: str) -> str:
    secret_file = os.environ.get(file_env_name)
    if secret_file:
        value = Path(secret_file).read_text(encoding="utf-8").strip()
    else:
        value = os.environ.get(env_name, "").strip()
    if not value:
        raise RuntimeError(f"missing {file_env_name} or {env_name}")
    return value


class RegistryTokenVerifier(TokenVerifier):
    def __init__(self, registry: CredentialRegistry):
        super().__init__(required_scopes=["memory"])
        self.registry = registry

    async def verify_token(self, token: str) -> AccessToken | None:
        record = self.registry.lookup(token)
        if record is None:
            return None
        return AccessToken(token=token, client_id="itavem-memory-mcp-v1",
                           subject=record.principal_id,
                           scopes=list(record.scopes),
                           expires_at=int(record.expires_at.timestamp()),
                           claims={"sub": record.principal_id})


class PooledConnection:
    """Connection proxy returning pooled connections after transaction cleanup."""
    def __init__(self, pool: ConnectionPool):
        self.pool = pool
        self.conn = pool.getconn()
        self.released = False

    def cursor(self):
        return self.conn.cursor()

    def __enter__(self):
        self.conn.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb):
        return self.conn.__exit__(exc_type, exc, tb)

    def close(self):
        if not self.released:
            self.released = True
            self.pool.putconn(self.conn)


def create_server(registry_path: str | None = None,
                  database_url: str | None = None) -> FastMCP:
    credentials_path = registry_path or os.environ.get("AGENT_CREDENTIALS_FILE", "/run/secrets/agent_credentials")
    registry = CredentialRegistry(credentials_path)
    verifier = RegistryTokenVerifier(registry)
    dsn = database_url or read_secret("DATABASE_URL", "DATABASE_URL_FILE")
    pool = ConnectionPool(conninfo=dsn, min_size=1, max_size=8,
                          kwargs={"row_factory": dict_row}, open=True)
    atexit.register(pool.close)
    repository = PostgresMemoryRepository(lambda: PooledConnection(pool))
    service = MemoryService(RegistryIdentityProvider(registry), repository)
    mcp = FastMCP("ITAVEM Memory MCP V1", auth=verifier)

    @mcp.custom_route("/healthz", methods=["GET"], include_in_schema=False)
    async def health_check(request: Request) -> JSONResponse:
        def db_check():
            with pool.connection(timeout=2) as connection:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT 1 AS alive")
                    return cursor.fetchone()["alive"] == 1
        try:
            if await asyncio.to_thread(db_check):
                return JSONResponse({"status": "ok"})
        except Exception:
            pass
        return JSONResponse({"status": "unavailable"}, status_code=503)

    def bearer() -> str:
        access = get_access_token()
        if access is None or not access.token:
            raise PermissionError("verified bearer credential required")
        if "memory" not in access.scopes:
            raise PermissionError("required memory scope missing")
        # Principal is mapped from this server-verified token, never from tool input.
        return access.token

    @mcp.tool
    def remember(kind: str, title: str, content: dict[str, Any] | None = None,
                 sources: list[dict[str, Any]] | None = None, classification: str = "INTERNAL",
                 occurred_at: str | None = None, experience_type: str = "task",
                 task_ref: str | None = None, expires_at: str | None = None,
                 learning_record: dict[str, Any] | None = None,
                 idempotency_key: str | None = None) -> dict:
        """Save knowledge, experience, or an explicitly self-reported learning record."""
        credential = bearer()
        if sources is None:
            sources = []
        if kind == "knowledge":
            if content is None:
                raise ValueError("content is required for knowledge")
            item = service.store_knowledge(credential, title, content, sources,
                                           classification, expires_at=expires_at)
        elif kind == "experience":
            if not occurred_at:
                raise ValueError("occurred_at is required for experiences")
            if content is None:
                raise ValueError("content is required for experiences")
            item = service.record_experience(credential, title, content, sources,
                occurred_at, experience_type, task_ref, classification,
                expires_at=expires_at)
        elif kind == "learning":
            if content is not None:
                raise ValueError("learning uses learning_record, not generic content")
            if learning_record is None or idempotency_key is None:
                raise ValueError("learning_record and idempotency_key are required for learning")
            item = service.record_learning(credential, title, learning_record, sources,
                idempotency_key, classification, expires_at=expires_at)
        else:
            raise ValueError("kind must be knowledge, experience, or learning")
        academic_state = None
        if kind == "learning":
            reviews = service.learning_reviews(credential, item.item_id)
            academic_state = ("reviewed" if any(
                review["reviewed_version_no"] == item.version_no for review in reviews)
                else "unreviewed")
        return {"item_id": item.item_id, "version": item.version_no,
                "classification": item.classification, "expires_at": item.expires_at,
                "validation_state": item.validation_state,
                "academic_state": academic_state}

    @mcp.tool
    def recall(query: str = "", limit: int = 20, item_id: str | None = None,
               include_history: bool = False) -> list[dict]:
        """Find authorized, unexpired memories using PostgreSQL text search."""
        credential = bearer()
        if include_history and not item_id:
            raise ValueError("include_history requires item_id")
        items = [service.read_item(credential, item_id)] if item_id else service.search(credential, query, limit)
        result = [{"item_id": item.item_id, "type": item.item_type,
                 "title": item.title, "content": item.content,
                 "classification": item.classification, "version": item.version_no,
                 "expires_at": item.expires_at, "sources": item.sources,
                 "validation_state": item.validation_state}
                for item in items]
        for item, entry in zip(items, result):
            if item.item_type == "learning":
                reviews = service.learning_reviews(credential, item.item_id)
                entry["academic_reviews"] = reviews
                entry["academic_state"] = ("reviewed" if any(
                    review["reviewed_version_no"] == item.version_no for review in reviews)
                    else "unreviewed")
        if include_history and result:
            result[0]["history"] = service.get_history(credential, item_id)
        return result

    @mcp.tool
    def revise_memory(item_id: str, content: dict[str, Any], reason: str) -> dict:
        """Append a version to an owned memory; earlier versions remain immutable."""
        item = service.append_version(bearer(), item_id, content, reason)
        return {"item_id": item.item_id, "version": item.version_no,
                "content_sha256": item.content_sha256}

    @mcp.tool
    def propose_shared_memory(item_id: str, recipient_principal_id: str,
                              purpose: str, collaboration_ref: str,
                              proposed_until: str) -> dict:
        """Record a pending sharing proposal. This does not create access."""
        proposal = service.propose_shared_memory(bearer(), item_id,
            recipient_principal_id, purpose, collaboration_ref, proposed_until)
        return {k: proposal[k] for k in ("proposal_id", "item_id", "recipient_principal_id",
                "purpose", "collaboration_ref", "proposed_until", "state", "created_at")}

    @mcp.tool
    def review_learning(item_id: str, expected_version_no: int, decision: str,
                        assessed_competencies: list[str], evidence_ids: list[str],
                        feedback: str, rationale: str) -> dict:
        """Append a separate academic reviewer decision; never edits learner claims."""
        review = service.review_learning(bearer(), item_id, expected_version_no,
            decision, assessed_competencies, evidence_ids, feedback, rationale)
        return {key: value for key, value in review.items() if key != "audit_event"}

    return mcp


def main():
    server = create_server()
    server.run(transport="http", host=os.environ.get("HOST", "0.0.0.0"),
               port=int(os.environ.get("PORT", "8000")), path="/mcp")


if __name__ == "__main__":
    main()
