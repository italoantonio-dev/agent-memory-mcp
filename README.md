# Agent Memory MCP

A reproducible, self-hostable MCP service for storing and retrieving agent knowledge, experience, and explicitly self-reported learning records. Built with Python, FastMCP, and PostgreSQL, it demonstrates authenticated tool access, owner-scoped authorization, row-level security (RLS), append-only version history, and audit-oriented records.

> **Status:** Independent portfolio copy of an existing prototype. This is a software demonstration, not a production deployment or security certification. Use synthetic data in a disposable local environment. Database migrations are not run at application startup.

## Capabilities

- Authenticated HTTP MCP server with a server-side bearer-token registry. The registry maps SHA-256 token fingerprints to principals, scopes, and expirations; raw tokens are not stored there.
- `remember`: save knowledge, experience, or a structured learning self-report.
- `recall`: read authorized items or search using PostgreSQL text search; item history is available on request.
- `revise_memory`: append a version without overwriting prior content.
- `propose_shared_memory`: create a pending sharing proposal; it does **not** grant access.
- `review_learning`: append a separate reviewer decision when token scope and item-level authorization permit it.
- PostgreSQL repository, transaction-scoped principal context, RLS migrations, and minimum-privilege role definitions; in-memory repository for unit tests.

## Architecture

```mermaid
flowchart LR
    A[Agent or MCP client] -->|HTTP + bearer token| M[MCP server<br/>FastMCP]
    M --> V[Token verifier]
    V --> R[Hash-only credential registry<br/>principal, scopes, expiry]
    M --> S[Memory service<br/>identity & authorization]
    S -->|transaction-local principal| P[PostgreSQL connection pool]
    P --> D[(PostgreSQL<br/>RLS + append-only records)]
    S --> I[In-memory repository<br/>unit tests]
    D --> K[Knowledge & experience]
    D --> L[Learning self-reports & reviews]
    D --> H[Versions, sources & audit events]
```

Identity is derived from the verified credential, never supplied as a tool argument. RLS is an additional database boundary, not a substitute for caller authentication or restricted database access.

## Requirements

- Python 3.12 (the supplied container image uses Python 3.12).
- Docker Engine and Docker Compose plugin for the containerized local run.
- PostgreSQL image via the provided Compose file for the full service path.

## Run the unit tests

From the repository root:

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -v
```

The local suite uses synthetic/in-memory repositories. Two opt-in tests that can mutate a local DEV service are skipped by default; do not enable them against production or persistent business data.

## Local Docker Compose demonstration

This setup is for a disposable local demonstration only. The MCP endpoint binds to loopback (`127.0.0.1:8000`). Never expose it directly to the internet.

1. Review `compose.yaml`, `Dockerfile`, and every SQL migration before use.
2. Create the required secret files locally with restrictive permissions; never commit them:

   ```bash
   mkdir -p secrets
   chmod 700 secrets
   # Create secrets/postgres_password, secrets/database_url,
   # and secrets/agent_credentials.json with synthetic local values.
   chmod 600 secrets/*
   ```

   `agent_credentials.example.json` shows the registry shape but contains no usable credential. Create a random synthetic bearer token of at least 32 characters, calculate its lowercase SHA-256 hex digest, and put only that digest in the registry. Each record needs `principal_id`, ISO-8601 timezone-aware `expires_at`, and `scopes` containing `memory`. Keep the raw demo token outside the repository and provide it only to your local MCP client.
3. Review and apply migrations deliberately to the disposable database. They are **not** auto-applied. Some migrations define roles and permissions; do not run them against a shared or production database.
4. Start and inspect the stack:

   ```bash
   docker compose up --build -d
   docker compose ps
   curl --fail http://127.0.0.1:8000/healthz
   ```

5. Connect an MCP client to `http://127.0.0.1:8000/mcp` using the synthetic bearer credential.
6. Stop the stack when finished:

   ```bash
   docker compose down
   ```

   `docker compose down -v` also deletes the local database volume; use it only when discarding demo data intentionally.

## Tool overview

| Tool | Purpose | Boundary |
|---|---|---|
| `remember` | Save knowledge, experience, or a learning record | Identity comes from the verified token |
| `recall` | Search or read authorized, unexpired items | PostgreSQL text search; no default vector retrieval |
| `revise_memory` | Append a new version | Earlier versions are retained |
| `propose_shared_memory` | Record a sharing proposal | Pending proposal does not grant access |
| `review_learning` | Append a separate academic review | Requires verified scope and item-specific authorization |

## Tests and verification

Run `python -m unittest discover -v`. The original prototype documentation reported 34 unit tests passing in an earlier run. In this prepared copy, the suite was run and reported **36 tests: 34 passed, 2 skipped** (the two opt-in DEV mutation tests). This is evidence for the executed local suite only; it does not validate migrations against PostgreSQL, Docker Compose, remote deployment, or production behavior.

SQL integration scripts in `tests/` are not run by the unit-test command. Review them and use only a disposable database with synthetic fixtures and an authorized local administrator. Keep opt-in mutation/restart tests disabled unless the target is confirmed to be disposable local DEV.

## Security and privacy notes

- The demo needs no real credentials or business records. Do not put either in test fixtures, logs, screenshots, commits, or issues.
- `.gitignore` excludes local secret files; this is a safeguard, not a substitute for reviewing the publication contents.
- Bearer verification, scope/expiry checks, default-deny authorization, append-only versioning, and RLS are implemented in code/schema. Their presence does not establish that a deployment is secure.
- `app.principal_id` is transaction context set by the service; it is not authentication. Restrict database access to the service runtime and use reviewed least-privilege roles.
- TLS termination, identity-provider integration, token issuance/rotation/revocation, backup/restore, monitoring, and deployment hardening need environment-specific design and verification.
- Do not use the example Compose file as a production deployment recipe.

## Limitations

- Retrieval uses PostgreSQL full-text search, not semantic/vector search. The optional pgvector migration has no selected embedding model or dimensions and is outside the default feature path.
- The credential registry is static; there is no integrated SSO/identity provider or automated token lifecycle.
- Sharing proposals remain pending until an authorized workflow grants item-level access; no MCP tool creates that grant.
- Unit tests use in-memory repositories and do not prove live-database RLS behavior. SQL checks do not prove end-to-end authentication, production pool behavior, or deployment security.
- Retention, deletion, backup/restore, and operations are not a complete production policy.
- Learning records are self-reports until independently reviewed; external claims and evidence are not verified by the service.

## Repository map

```text
src/itavem_memory/   service, authorization, repositories, MCP server
migrations/          PostgreSQL schema and role migrations (review before use)
tests/               unit tests and opt-in/local SQL checks
compose.yaml         disposable local demonstration stack
Dockerfile           container image definition
```

## 90-second demo script

- **0–10s — Problem:** “Agents need persistent context, but shared memory needs explicit identity and access boundaries.”
- **10–25s — Architecture:** Show the diagram. Explain that the server verifies the bearer token and derives the principal; the model cannot choose an owner ID.
- **25–45s — Save and recall:** With a synthetic token and synthetic content, call `remember`, then `recall`. Note that this version uses PostgreSQL text search.
- **45–60s — Versioning:** Call `revise_memory`; show that it appends a version and preserves earlier history.
- **60–75s — Authorization:** Attempt to read another synthetic principal's item and show denial. Explain that a sharing proposal remains pending and grants no access.
- **75–90s — Trade-offs:** Show the local unit-suite result. State the limits: no vector retrieval, no production deployment claim, and live database/RLS checks are separate from unit tests.

Record only with a disposable local database, synthetic identities, and synthetic records. Keep tokens and environment values off screen.

## LinkedIn project description

**Agent Memory MCP** is a self-hostable MCP service for agent knowledge, experience, and learning records. Built with Python, FastMCP, and PostgreSQL, it demonstrates identity-derived authorization, scoped recall, append-only memory versioning, audit-oriented data structures, and PostgreSQL row-level security. The current retrieval path uses PostgreSQL full-text search; vector search and production identity-provider integration are not included. This repository is a reproducible engineering demonstration, not a production security certification.

## First technical LinkedIn post

I’ve been exploring a practical question in agent engineering: **how can an AI agent retain useful context without turning memory into an unbounded, shared data store?**

I prepared **Agent Memory MCP**, a Python service that exposes memory operations through the Model Context Protocol and stores records in PostgreSQL.

A few design choices:

- The service derives the principal from a verified bearer credential; tools do not accept a caller-selected owner ID.
- Revisions are append-only, so updates create a new version instead of silently replacing history.
- A sharing proposal is only a proposal—it does not grant access by itself.
- Retrieval currently uses PostgreSQL text search. I’m not presenting it as vector or semantic memory.

The local unit suite in this prepared copy reports 34 passing tests and two opt-in DEV tests skipped. That is evidence about the local Python tests, not a claim of production homologation or complete database-security validation.

I’m documenting this as a reproducible engineering demo, including its limitations and the checks that remain separate from unit testing. The goal is to make the trade-offs visible—not to imply that adding an MCP server automatically makes agent memory safe.

#AIEngineering #AgenticAI #MCP #LLM #Python #PostgreSQL

---

Prepared as an independent portfolio copy of an existing ITAVEM prototype. No operational services were modified, and this repository is not intended to contain credentials or business datasets.
