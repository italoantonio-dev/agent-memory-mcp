import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from itavem_memory.auth import (ACLGrant, AccessDenied, AuthenticationError,
                                AuthenticatedPrincipal, SyntheticIdentityProvider)
from itavem_memory.repository import InMemoryRepository
from itavem_memory.service import MemoryService


NOW = "2026-12-06T12:00:00+00:00"

def principal(subject, expires="2027-01-01T00:00:00+00:00"):
    return AuthenticatedPrincipal(subject, datetime.fromisoformat(expires),
                                  "synthetic-test-idp", "synthetic-token-ref")


def grant(resource, subject, action="read", effect="allow", until="2026-12-07T00:00:00+00:00", revoked=None):
    return ACLGrant(resource, subject, action, effect,
                    datetime.fromisoformat("2026-12-01T00:00:00+00:00"),
                    datetime.fromisoformat(until), "agent-A",
                    datetime.fromisoformat(revoked) if revoked else None,
                    "synthetic collaboration", "fixture-task")


class MemoryAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.repo = InMemoryRepository()
        self.idp = SyntheticIdentityProvider({
            "fixture-credential-A": principal("agent-A"),
            "fixture-credential-B": principal("agent-B"),
            "expired-fixture": principal("agent-C", "2026-12-06T11:00:00+00:00"),
        })
        self.service = MemoryService(self.idp, self.repo)
        self.item = self.service.record_experience(
            "fixture-credential-A", "synthetic task", {"summary": "synthetic outcome"},
            [{"source_type": "task", "title": "fixture", "classification": "INTERNAL"}],
            "2026-12-06T10:00:00+00:00", now=NOW)

    def test_owner_identity_is_derived_from_authenticated_principal(self):
        self.assertEqual(self.item.owner_principal_id, "agent-A")
        self.assertEqual(self.service.read_item("fixture-credential-A", self.item.item_id, NOW).item_id,
                         self.item.item_id)

    def test_unrecognized_name_or_missing_credential_is_denied(self):
        with self.assertRaises(AuthenticationError):
            self.service.read_item("agent-A", self.item.item_id, NOW)
        with self.assertRaises(AuthenticationError):
            self.service.read_item("", self.item.item_id, NOW)

    def test_expired_identity_is_denied_and_not_logged_as_content(self):
        with self.assertRaises(AuthenticationError):
            self.service.read_item("expired-fixture", self.item.item_id, NOW)
        event = self.repo.audit_events[-1]
        self.assertEqual(event["reason_code"], "invalid_or_expired_identity")
        self.assertEqual(event["metadata"], {})
        self.assertNotIn("credential", event)

    def test_cross_agent_read_is_denied_and_audited(self):
        with self.assertRaises(AccessDenied):
            self.service.read_item("fixture-credential-B", self.item.item_id, NOW)
        event = self.repo.audit_events[-1]
        self.assertEqual(event["actor_principal_id"], "agent-B")
        self.assertEqual(event["outcome"], "denied")
        self.assertNotIn("summary", event["metadata"])

    def test_knowledge_store_and_retrieval_are_owner_scoped(self):
        note = self.service.store_knowledge("fixture-credential-A", "synthetic API contract",
            {"summary": "approved fixture terms"}, [{"source_type": "document", "title": "fixture"}],
            now=NOW)
        self.assertEqual(self.service.read_item("fixture-credential-A", note.item_id, NOW).item_type,
                         "knowledge")
        self.assertEqual([x.item_id for x in self.service.search("fixture-credential-A", "contract", now=NOW)],
                         [note.item_id])
        with self.assertRaises(AccessDenied):
            self.service.read_item("fixture-credential-B", note.item_id, NOW)

    def test_search_is_scoped_to_authenticated_owner(self):
        self.service.record_experience("fixture-credential-B", "other synthetic task",
                                       {"summary": "private marker"}, [],
                                       "2026-12-06T10:00:00+00:00", now=NOW)
        results = self.service.search("fixture-credential-A", "synthetic", now=NOW)
        self.assertEqual([x.owner_principal_id for x in results], ["agent-A"])

    def test_active_item_read_grant_is_scoped_and_read_only(self):
        self.repo.grants.append(grant(self.item.item_id, "agent-B"))
        self.assertEqual(self.service.read_item("fixture-credential-B", self.item.item_id, NOW).item_id,
                         self.item.item_id)
        with self.assertRaises(AccessDenied):
            self.service.append_version("fixture-credential-B", self.item.item_id,
                                        {"summary": "unauthorized"}, "test", NOW)

    def test_expired_or_revoked_grant_does_not_authorize(self):
        self.repo.grants.append(grant(self.item.item_id, "agent-B", until="2026-12-06T11:00:00+00:00"))
        with self.assertRaises(AccessDenied):
            self.service.read_item("fixture-credential-B", self.item.item_id, NOW)
        self.repo.grants[:] = [grant(self.item.item_id, "agent-B", revoked="2026-12-06T11:00:00+00:00")]
        with self.assertRaises(AccessDenied):
            self.service.read_item("fixture-credential-B", self.item.item_id, NOW)

    def test_explicit_deny_overrides_allow(self):
        self.repo.grants.extend([grant(self.item.item_id, "agent-B"),
                                 grant(self.item.item_id, "agent-B", effect="deny")])
        with self.assertRaises(AccessDenied):
            self.service.read_item("fixture-credential-B", self.item.item_id, NOW)

    def test_restricted_source_classification_is_inherited_and_blocks_owner(self):
        with self.assertRaises(AccessDenied):
            self.service.record_experience("fixture-credential-A", "restricted synthetic",
                {"summary": "synthetic"}, [{"classification": "RESTRICTED"}],
                "2026-12-06T10:00:00+00:00", now=NOW)
        self.assertEqual(len(self.repo.items), 1)

    def test_source_classification_is_not_lowered(self):
        item = self.service.record_experience("fixture-credential-A", "confidential synthetic",
            {"summary": "synthetic"}, [{"classification": "CONFIDENTIAL"}],
            "2026-12-06T10:00:00+00:00", now=NOW)
        self.assertEqual(item.classification, "CONFIDENTIAL")

    def test_version_history_and_audit_are_append_only(self):
        revised = self.service.append_version("fixture-credential-A", self.item.item_id,
                                              {"summary": "revised synthetic"}, "correction", NOW)
        self.assertEqual(revised.version_no, 2)
        self.assertEqual([v["version_no"] for v in revised.versions], [1, 2])
        history = self.service.get_history("fixture-credential-A", self.item.item_id, NOW)
        self.assertEqual([v["version_no"] for v in history], [1, 2])
        self.assertEqual(history[0]["sources"], history[1]["sources"])
        self.assertEqual(len(history[0]["sources"]), 1)
        self.assertNotEqual(revised.versions[0]["content_sha256"], revised.versions[1]["content_sha256"])
        self.assertTrue(any(event["action"] == "append_version" for event in self.repo.audit_events))

    def test_unknown_classification_fails_closed(self):
        with self.assertRaises(ValueError):
            self.service.record_experience("fixture-credential-A", "bad classification",
                {"summary": "synthetic"}, [{"classification": "MAGIC"}],
                "2026-12-06T10:00:00+00:00", now=NOW)

    def test_expiry_blocks_owner_recall_and_revision_without_deleting_history(self):
        item = self.service.store_knowledge("fixture-credential-A", "expiring synthetic",
            {"summary": "fixture"}, [], now=NOW,
            expires_at="2027-01-02T00:00:00+00:00")
        self.idp._credentials["fixture-credential-A"] = principal(
            "agent-A", "2028-01-01T00:00:00+00:00")
        before = len(item.versions)
        expired_at = "2027-01-02T00:00:00+00:00"
        with self.assertRaises(AccessDenied):
            self.service.read_item("fixture-credential-A", item.item_id, expired_at)
        self.assertEqual(self.service.search("fixture-credential-A", "expiring",
                                             now=expired_at), [])
        with self.assertRaises(AccessDenied):
            self.service.append_version("fixture-credential-A", item.item_id,
                                        {"summary": "late"}, "after expiry", expired_at)
        self.assertEqual(len(self.repo.items[item.item_id].versions), before)

    def test_expiry_must_be_future_and_source_classification_is_inherited(self):
        with self.assertRaises(ValueError):
            self.service.store_knowledge("fixture-credential-A", "past", {}, [], now=NOW,
                                         expires_at=NOW)
        item = self.service.store_knowledge("fixture-credential-A", "classified", {},
            [{"source_type": "document", "classification": "CONFIDENTIAL"}], now=NOW)
        self.assertEqual(item.classification, "CONFIDENTIAL")

    def test_share_proposal_does_not_publish_acl(self):
        original_acl_count = len(self.repo.grants)
        proposal = self.service.propose_shared_memory("fixture-credential-A", self.item.item_id,
            "agent-B", "synthetic review", "fixture-123", "2026-12-07T00:00:00+00:00", now=NOW)
        self.assertEqual(proposal["state"], "pending")
        self.assertEqual(len(self.repo.grants), original_acl_count)
        with self.assertRaises(AccessDenied):
            self.service.read_item("fixture-credential-B", self.item.item_id, NOW)

    def test_sharing_cannot_be_proposed_by_non_owner(self):
        with self.assertRaises(AccessDenied):
            self.service.propose_shared_memory("fixture-credential-B", self.item.item_id,
                "agent-C", "synthetic review", "fixture-123", "2026-12-07T00:00:00+00:00", now=NOW)


if __name__ == "__main__":
    unittest.main(verbosity=2)
