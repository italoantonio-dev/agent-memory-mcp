import hashlib
import ast
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from itavem_memory.credentials import CredentialRegistry, RegistryIdentityProvider
from itavem_memory.repository import PostgresMemoryRepository


class CredentialRegistryTests(unittest.TestCase):
    def test_hash_registry_does_not_accept_model_selected_principal(self):
        token = "synthetic-secret-token-A-with-at-least-32-bytes"
        record = {"schema_version": 1, "credentials": {
            hashlib.sha256(token.encode()).hexdigest(): {
                "principal_id": "agent-A", "expires_at": "2027-01-01T00:00:00+00:00",
                "scopes": ["memory", "learning:review"]}}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "credentials.json"
            path.write_text(json.dumps(record), encoding="utf-8")
            registry = CredentialRegistry(path)
            self.assertEqual(registry.lookup(token).principal_id, "agent-A")
            authenticated = RegistryIdentityProvider(registry).authenticate(token)
            self.assertEqual(authenticated.subject_id, "agent-A")
            self.assertIn("learning:review", authenticated.scopes)
            self.assertIsNone(registry.lookup("synthetic-secret-token-B-with-at-least-32-bytes"))
            self.assertIsNone(registry.lookup(token, datetime(2027, 1, 1, tzinfo=timezone.utc)))


class _FakeCursor:
    def __init__(self, conn):
        self.conn = conn
    def execute(self, query, params=()):
        if "set_config('app.principal_id'" in query:
            self.conn.local_principal = params[0]
            self.conn.seen.append(self.conn.local_principal)
    def close(self):
        pass


class _FakeConnection:
    def __init__(self):
        self.local_principal = ""
        self.seen = []
    def cursor(self):
        return _FakeCursor(self)
    def __enter__(self):
        self.before = self.local_principal
        return self
    def __exit__(self, exc_type, exc, tb):
        # PostgreSQL SET LOCAL state resets when the transaction ends.
        self.local_principal = self.before
    def close(self):
        pass


class SessionIsolationTests(unittest.TestCase):
    def test_reused_backend_gets_transaction_local_principal_for_each_request(self):
        backend = _FakeConnection()
        repo = PostgresMemoryRepository(lambda: backend)
        with repo._session("agent-A") as cur:
            self.assertEqual(backend.local_principal, "agent-A")
        self.assertEqual(backend.local_principal, "")
        with repo._session("agent-B") as cur:
            self.assertEqual(backend.local_principal, "agent-B")
        self.assertEqual(backend.seen, ["agent-A", "agent-B"])
        self.assertEqual(backend.local_principal, "")


class MCPIdentityBoundaryTests(unittest.TestCase):
    def test_tool_schemas_cannot_receive_owner_or_authenticated_principal(self):
        source = (Path(__file__).resolve().parents[1] / "src/itavem_memory/server.py").read_text()
        tree = ast.parse(source)
        tools = {node.name: node for node in ast.walk(tree)
                 if isinstance(node, ast.FunctionDef) and node.name in
                 {"remember", "recall", "revise_memory", "propose_shared_memory", "review_learning"}}
        self.assertEqual(set(tools), {"remember", "recall", "revise_memory",
                                     "propose_shared_memory", "review_learning"})
        forbidden = {"principal_id", "agent_id", "owner_principal_id", "reviewer_principal_id"}
        for node in tools.values():
            args = {arg.arg for arg in node.args.args}
            self.assertTrue(args.isdisjoint(forbidden), node.name)
            self.assertTrue(any(isinstance(child, ast.Call) and
                                isinstance(child.func, ast.Name) and child.func.id == "bearer"
                                for child in ast.walk(node)), node.name)


class LearningMigrationSafetyTests(unittest.TestCase):
    def test_learning_delta_is_additive_forced_rls_and_append_only(self):
        migration = (Path(__file__).resolve().parents[1] / "migrations/006_learning_records.sql").read_text()
        for table in ("memory_idempotency_keys", "memory_learning_reviews"):
            self.assertIn(f"CREATE TABLE memory.{table}", migration)
            self.assertIn(f"ALTER TABLE memory.{table} ENABLE ROW LEVEL SECURITY", migration)
            self.assertIn(f"ALTER TABLE memory.{table} FORCE ROW LEVEL SECURITY", migration)
            self.assertIn(f"CREATE TRIGGER memory_learning_{'idempotency' if table.endswith('keys') else 'reviews'}_immutable", migration)
            self.assertIn("EXECUTE FUNCTION memory.reject_history_mutation()", migration)
        self.assertIn("action = 'review' AND allow_review.effect = 'allow'", migration)
        self.assertIn("action = 'review' AND deny_review.effect = 'deny'", migration)
        self.assertIn("reviewed_version_no", migration)
        self.assertIn("memory.guard_learning_review_evidence()", migration)
        self.assertIn("review evidence must belong to the learner record", migration)
        self.assertIn("memory_runtime_role", migration)
        self.assertNotIn("DROP TABLE", migration.upper())
        self.assertNotIn("CREATE ROLE", migration.upper())


if __name__ == "__main__":
    unittest.main(verbosity=2)
