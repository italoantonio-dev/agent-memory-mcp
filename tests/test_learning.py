import sys
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from itavem_memory.auth import (ACLGrant, AccessDenied, AuthenticatedPrincipal,
                                SyntheticIdentityProvider)
from itavem_memory.repository import InMemoryRepository
from itavem_memory.service import IdempotencyConflict, MemoryService


NOW = "2026-12-07T10:00:00+00:00"
EXPIRY = "2027-01-01T00:00:00+00:00"


def principal(subject, scopes=()):
    return AuthenticatedPrincipal(subject, datetime.fromisoformat(EXPIRY),
                                  "synthetic-test-idp", f"fingerprint-{subject}", tuple(scopes))


def learning_record():
    return {
        "modules": [{"code": "M01", "version": "0.1"}],
        "competencies": ["C02-R1", "C02-R2"],
        "activities": [{"activity_id": "ACT-SYN-1", "type": "case", "title": "Caso sintético"}],
        "assessments": [{"method": "applied_case", "result": "self-reported application"}],
        "evidence": [{"evidence_id": "E-SYN-1", "kind": "response", "reference": "synthetic://response/1"}],
        "feedback": ["Quero reforçar o cálculo dos indicadores."],
        "self_report": {"summary": "Afirmo que apliquei conceitos ao caso.", "confidence": "medium"},
    }


def review_grant(item_id, reviewer="reviewer-A", owner="learner-A", action="review", effect="allow"):
    return ACLGrant(item_id, reviewer, action, effect,
        datetime.fromisoformat("2026-12-01T00:00:00+00:00"),
        datetime.fromisoformat("2027-01-01T00:00:00+00:00"), owner,
        None, "Academic review", "synthetic-academy-case")


class LearningRecordTests(unittest.TestCase):
    def setUp(self):
        self.repo = InMemoryRepository()
        self.idp = SyntheticIdentityProvider({
            "learner-token": principal("learner-A"),
            "reviewer-token": principal("reviewer-A", ("memory", "learning:review")),
            "unscoped-reviewer-token": principal("reviewer-B", ("memory",)),
        })
        self.service = MemoryService(self.idp, self.repo)

    def create(self, record=None, key="synthetic-key-0001", credential="learner-token"):
        return self.service.record_learning(credential, "M01 synthetic learning",
            record if record is not None else learning_record(), [], key, now=NOW)

    def test_remember_learning_records_claim_under_authenticated_identity(self):
        item = self.create()
        self.assertEqual(item.item_type, "learning")
        self.assertEqual(item.space_type, "learning")
        self.assertEqual(item.validation_state, "draft")
        self.assertEqual(item.content["self_report"]["asserted_by_principal_id"], "learner-A")
        self.assertEqual(item.content["self_report"]["status"], "unreviewed")
        self.assertEqual(item.content["assessments"][0]["claim_status"], "unreviewed")
        self.assertNotIn("academic_approval", item.content)

    def test_learning_requires_all_academic_record_components_and_evidence_ids(self):
        bad = learning_record()
        bad.pop("modules")
        with self.assertRaises(ValueError):
            self.create(bad)
        bad = learning_record()
        bad["evidence"] = [{"kind": "response"}]
        with self.assertRaises(ValueError):
            self.create(bad, key="synthetic-key-0002")

    def test_agent_cannot_submit_caller_selected_author_or_approval_state(self):
        bad = learning_record()
        bad["reviewer_principal_id"] = "reviewer-A"
        with self.assertRaises(ValueError):
            self.create(bad)
        self.assertEqual(len(self.repo.items), 0)

    def test_idempotent_replay_returns_same_record_without_new_version(self):
        one = self.create()
        replay = self.service.record_learning("learner-token", "M01 synthetic learning",
            learning_record(), [], "synthetic-key-0001", now="2026-12-08T10:00:00+00:00")
        self.assertEqual(one.item_id, replay.item_id)
        self.assertEqual(len(self.repo.items), 1)
        self.assertEqual(replay.version_no, 1)
        self.assertEqual(self.repo.audit_events[-1]["action"], "remember_learning_replay")
        self.assertEqual(self.repo.audit_events[-1]["metadata"]["item_type"], "learning")

    def test_same_idempotency_key_with_different_body_is_rejected(self):
        self.create()
        changed = learning_record()
        changed["self_report"]["summary"] = "different synthetic content"
        with self.assertRaises(IdempotencyConflict):
            self.create(changed)
        self.assertEqual(len(self.repo.items), 1)

    def test_idempotency_key_is_validated_and_not_stored_raw(self):
        with self.assertRaises(ValueError):
            self.create(key="tiny")
        self.create()
        saved_key = next(iter(self.repo.idempotency))[1]
        self.assertEqual(len(saved_key), 64)
        self.assertNotEqual(saved_key, "synthetic-key-0001")

    def test_reviewer_needs_verified_scope_and_item_review_acl(self):
        item = self.create()
        kwargs = dict(item_id=item.item_id, expected_version_no=1, decision="approved",
                      assessed_competencies=["C02-R1"], evidence_ids=["E-SYN-1"],
                      feedback="Evidence supports this bounded result.", rationale="Synthetic review.", now=NOW)
        with self.assertRaises(AccessDenied):
            self.service.review_learning("unscoped-reviewer-token", **kwargs)
        with self.assertRaises(AccessDenied):
            self.service.review_learning("reviewer-token", **kwargs)
        self.assertEqual(self.repo.learning_review_rows, [])

    def test_learner_cannot_approve_own_self_report(self):
        item = self.create()
        self.repo.grants.append(review_grant(item.item_id, reviewer="learner-A"))
        with self.assertRaises(AccessDenied):
            self.service.review_learning("learner-token", item.item_id, 1, "approved",
                ["C02-R1"], ["E-SYN-1"], "feedback", "rationale", NOW)

    def test_authorized_review_is_separate_append_only_record(self):
        item = self.create()
        self.repo.grants.append(review_grant(item.item_id))
        review = self.service.review_learning("reviewer-token", item.item_id, 1, "approved",
            ["C02-R1"], ["E-SYN-1"], "Evidence supports this bounded result.",
            "Reviewed against synthetic criteria.", NOW)
        self.assertEqual(review["reviewer_principal_id"], "reviewer-A")
        self.assertEqual(review["decision"], "approved")
        self.assertEqual(self.repo.items[item.item_id].validation_state, "draft")
        self.assertEqual(self.repo.items[item.item_id].content["self_report"]["status"], "unreviewed")
        self.assertEqual(len(self.service.learning_reviews("learner-token", item.item_id, NOW)), 1)

    def test_learning_revision_reopens_self_report_without_rewriting_review(self):
        item = self.create()
        self.repo.grants.append(review_grant(item.item_id))
        approved = self.service.review_learning("reviewer-token", item.item_id, 1, "approved",
            ["C02-R1"], ["E-SYN-1"], "Bounded approval.", "Synthetic review.", NOW)
        updated = self.service.append_version("learner-token", item.item_id,
            {**item.content, "self_report": {"summary": "Revised claim",
                "asserted_by_principal_id": "spoofed-reviewer", "status": "approved"}},
            "learner revision", NOW)
        self.assertEqual(updated.version_no, 2)
        self.assertEqual(updated.content["self_report"]["asserted_by_principal_id"], "learner-A")
        self.assertEqual(updated.content["self_report"]["status"], "unreviewed")
        reviews = self.service.learning_reviews("learner-token", item.item_id, NOW)
        self.assertEqual(len(reviews), 1)
        self.assertEqual(reviews[0]["review_id"], approved["review_id"])
        self.assertEqual(reviews[0]["reviewed_version_no"], 1)

    def test_learning_revision_rejects_malformed_schema_without_new_version(self):
        item = self.create()
        bad = {**item.content}
        bad.pop("modules")
        with self.assertRaises(ValueError):
            self.service.append_version("learner-token", item.item_id, bad,
                                        "bad schema", NOW)
        self.assertEqual(self.repo.items[item.item_id].version_no, 1)

    def test_review_must_reference_submitted_competencies_and_evidence(self):
        item = self.create()
        self.repo.grants.append(review_grant(item.item_id))
        for competencies, evidence in ((["C99"], ["E-SYN-1"]), (["C02-R1"], ["E-MISSING"])):
            with self.assertRaises(ValueError):
                self.service.review_learning("reviewer-token", item.item_id, 1, "approved",
                    competencies, evidence, "feedback", "rationale", NOW)
        self.assertEqual(self.repo.learning_review_rows, [])

    def test_stale_review_version_is_rejected(self):
        item = self.create()
        self.repo.grants.append(review_grant(item.item_id))
        self.service.append_version("learner-token", item.item_id,
            {**item.content, "self_report": {**item.content["self_report"], "status": "unreviewed"}},
            "synthetic correction", NOW)
        with self.assertRaisesRegex(ValueError, "current version"):
            self.service.review_learning("reviewer-token", item.item_id, 1, "approved",
                ["C02-R1"], ["E-SYN-1"], "feedback", "rationale", NOW)


if __name__ == "__main__":
    unittest.main(verbosity=2)
