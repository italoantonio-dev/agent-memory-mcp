"""Memory Service boundary. Repository implementations supply persistence."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Protocol, Sequence
from uuid import uuid4

from .auth import (ACLGrant, AccessDenied, AuthenticationError,
                   IdentityProvider, MemoryResource, authorize, parse_time)


@dataclass
class MemoryItem:
    item_id: str
    owner_principal_id: str
    space_type: str
    item_type: str
    classification: str
    validation_state: str
    title: str
    content: dict
    content_sha256: str
    version_no: int
    created_at: str
    sources: list[dict] = field(default_factory=list)
    versions: list[dict] = field(default_factory=list)
    occurred_at: str | None = None
    expires_at: str | None = None

    def resource(self) -> MemoryResource:
        return MemoryResource(self.item_id, self.owner_principal_id,
                              self.space_type, self.classification)


class MemoryRepository(Protocol):
    def create_item(self, item: MemoryItem, experience_type: str,
                    task_ref: str | None, audit_event: dict,
                    idempotency_key: str | None = None,
                    request_hash: str | None = None) -> MemoryItem: ...
    def get_item(self, principal_id: str, item_id: str) -> MemoryItem | None: ...
    def search(self, principal_id: str, query: str, limit: int) -> list[MemoryItem]: ...
    def append_version(self, principal_id: str, item_id: str, version: dict,
                       audit_event: dict) -> MemoryItem | None: ...
    def active_grants(self, principal_id: str, item_id: str, at: datetime) -> list[ACLGrant]: ...
    def audit(self, event: dict) -> None: ...
    def propose_share(self, proposal: dict) -> dict: ...
    def create_learning_review(self, review: dict) -> dict: ...
    def learning_reviews(self, principal_id: str, item_id: str) -> list[dict]: ...


class IdempotencyConflict(ValueError):
    """An idempotency key was reused with a different request body."""


class MemoryService:
    def __init__(self, identity_provider: IdentityProvider, repository: MemoryRepository):
        self.identity_provider = identity_provider
        self.repository = repository

    def _principal(self, credential: str, now=None):
        try:
            return self.identity_provider.authenticate(credential, now)
        except AuthenticationError:
            self.repository.audit(self._audit(None, "authenticate", None,
                                              "denied", "invalid_or_expired_identity", now))
            raise

    @staticmethod
    def _audit(actor: str | None, action: str, resource_id: str | None,
               outcome: str, reason: str, now=None) -> dict:
        stamp = parse_time(now).isoformat()
        return {"actor_principal_id": actor, "action": action,
                "resource_type": "memory_item", "resource_id": resource_id,
                "outcome": outcome, "reason_code": reason, "occurred_at": stamp,
                "metadata": {}}

    @staticmethod
    def _new_item(principal, item_type: str, title: str, content: dict,
                  sources: Sequence[dict], classification: str, now=None,
                  occurred_at: str | None = None,
                  validation_state: str = "provisional") -> MemoryItem:
        if not isinstance(title, str) or not title.strip() or not isinstance(content, dict):
            raise ValueError("title and object content are required")
        if classification not in {"PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED", "SECRET_REFERENCE"}:
            raise ValueError("unknown classification")
        if isinstance(sources, (str, bytes)) or not isinstance(sources, Sequence) \
                or any(not isinstance(source, dict) for source in sources):
            raise ValueError("sources must be a sequence of source objects")
        ranks = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2,
                 "RESTRICTED": 3, "SECRET_REFERENCE": 4}
        copied_content, copied_sources = deepcopy(content), deepcopy(list(sources))
        source_classes = [str(source.get("classification", "INTERNAL")) for source in copied_sources]
        if any(label not in ranks for label in source_classes):
            raise ValueError("source has unknown classification")
        effective = max([classification] + source_classes, key=lambda label: ranks[label])
        stamp = parse_time(now).isoformat()
        body = json.dumps(copied_content, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        checksum = hashlib.sha256(body.encode("utf-8")).hexdigest()
        version = {"version_no": 1, "title": title.strip(), "content": copied_content,
                   "content_sha256": checksum, "created_at": stamp,
                   "created_by": principal.subject_id, "reason": "initial_record",
                   "sources": deepcopy(copied_sources)}
        space_type = "learning" if item_type == "learning" else "agent_specialized"
        return MemoryItem(str(uuid4()), principal.subject_id, space_type, item_type,
                          effective, validation_state, title.strip(), copied_content,
                          checksum, 1, stamp, copied_sources, [version],
                          parse_time(occurred_at).isoformat() if occurred_at else None)

    def record_experience(self, credential: str, title: str, content: dict,
                          sources: Sequence[dict], occurred_at: str,
                          experience_type: str = "task", task_ref: str | None = None,
                          classification: str = "INTERNAL", now=None,
                          expires_at: str | None = None) -> MemoryItem:
        principal = self._principal(credential, now)
        item = self._new_item(principal, "experience", title, content, sources,
                              classification, now, occurred_at)
        item.expires_at = self._validated_expiry(expires_at, now)
        decision = authorize(principal, item.resource(), "create", now=now)
        if not decision.allowed:
            self.repository.audit(self._audit(principal.subject_id, "create", item.item_id,
                                              "denied", decision.reason_code, now))
            raise AccessDenied(decision.reason_code)
        event = self._audit(principal.subject_id, "record_experience", item.item_id,
                            "recorded", "individual_owner_scope", now)
        return self.repository.create_item(item, experience_type, task_ref, event)

    def store_knowledge(self, credential: str, title: str, content: dict,
                        sources: Sequence[dict], classification: str = "INTERNAL",
                        now=None, expires_at: str | None = None) -> MemoryItem:
        principal = self._principal(credential, now)
        item = self._new_item(principal, "knowledge", title, content, sources,
                              classification, now)
        item.expires_at = self._validated_expiry(expires_at, now)
        decision = authorize(principal, item.resource(), "create", now=now)
        if not decision.allowed:
            self.repository.audit(self._audit(principal.subject_id, "create", item.item_id,
                                              "denied", decision.reason_code, now))
            raise AccessDenied(decision.reason_code)
        event = self._audit(principal.subject_id, "store_knowledge", item.item_id,
                            "recorded", "individual_owner_scope", now)
        return self.repository.create_item(item, None, None, event)

    @staticmethod
    def _learning_payload(learning_record: dict, principal_id: str, now=None) -> dict:
        if not isinstance(learning_record, dict):
            raise ValueError("learning_record object is required")
        required = {"modules", "competencies", "activities", "assessments", "evidence", "self_report"}
        if set(learning_record) - (required | {"feedback"}):
            raise ValueError("learning_record has unsupported fields")
        missing = required - set(learning_record)
        if missing:
            raise ValueError("learning_record missing: " + ", ".join(sorted(missing)))
        for key in ("modules", "competencies", "activities", "assessments", "evidence"):
            if not isinstance(learning_record[key], list):
                raise ValueError(f"{key} must be a list")
        if not all(learning_record[key] for key in ("modules", "competencies", "activities", "assessments", "evidence")):
            raise ValueError("modules, competencies, activities, assessments, and evidence must be non-empty")
        if not isinstance(learning_record["self_report"], dict):
            raise ValueError("self_report must be an object")
        for module in learning_record["modules"]:
            if not isinstance(module, dict) or not all(isinstance(module.get(k), str) and module[k].strip()
                                                       for k in ("code", "version")):
                raise ValueError("each module requires code and version")
        for competency in learning_record["competencies"]:
            if not isinstance(competency, str) or not competency.strip():
                raise ValueError("competencies must be non-empty identifiers")
        for collection in ("activities", "assessments", "evidence"):
            if any(not isinstance(entry, dict) or not entry for entry in learning_record[collection]):
                raise ValueError(f"{collection} entries must be non-empty objects")
        for evidence in learning_record["evidence"]:
            evidence_id = evidence.get("evidence_id")
            if not isinstance(evidence_id, str) or not evidence_id.strip():
                raise ValueError("each evidence entry requires evidence_id")
        feedback = learning_record.get("feedback", [])
        if not isinstance(feedback, list) or any(not isinstance(v, (str, dict)) for v in feedback):
            raise ValueError("feedback must be a list of strings or objects")
        # All submitted results remain a learner claim. The authenticated subject
        # and status are server supplied and cannot be self-promoted to approved.
        return {"record_schema_version": 1,
                "modules": deepcopy(learning_record["modules"]),
                "competencies": deepcopy(learning_record["competencies"]),
                "activities": deepcopy(learning_record["activities"]),
                "assessments": [{"self_report": deepcopy(value),
                                 "asserted_by_principal_id": principal_id,
                                 "claim_status": "unreviewed"}
                                for value in learning_record["assessments"]],
                "evidence": deepcopy(learning_record["evidence"]),
                "feedback": deepcopy(feedback),
                "self_report": {**deepcopy(learning_record["self_report"]),
                                "asserted_by_principal_id": principal_id,
                                "recorded_at": parse_time(now).isoformat(),
                                "status": "unreviewed"}}

    def record_learning(self, credential: str, title: str, learning_record: dict,
                        sources: Sequence[dict], idempotency_key: str,
                        classification: str = "INTERNAL", now=None,
                        expires_at: str | None = None) -> MemoryItem:
        principal = self._principal(credential, now)
        if (not isinstance(idempotency_key, str) or not 8 <= len(idempotency_key) <= 128
                or any(ch.isspace() for ch in idempotency_key)):
            raise ValueError("idempotency_key must be 8–128 non-whitespace characters")
        payload = self._learning_payload(learning_record, principal.subject_id, now)
        item = self._new_item(principal, "learning", title, payload, sources,
                              classification, now, validation_state="draft")
        item.expires_at = self._validated_expiry(expires_at, now)
        decision = authorize(principal, item.resource(), "create", now=now)
        if not decision.allowed:
            self.repository.audit(self._audit(principal.subject_id, "remember_learning",
                item.item_id, "denied", decision.reason_code, now))
            raise AccessDenied(decision.reason_code)
        canonical = json.dumps({"owner_principal_id": principal.subject_id,
            "title": item.title, "learning_record": learning_record,
            "sources": item.sources, "classification": item.classification,
            "expires_at": item.expires_at}, sort_keys=True, ensure_ascii=False,
            separators=(",", ":"))
        request_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        key_hash = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()
        event = self._audit(principal.subject_id, "remember_learning", item.item_id,
                            "recorded", "agent_self_report_unreviewed", now)
        event["metadata"] = {"item_type": "learning", "record_schema_version": 1,
                             "idempotency_key_sha256": key_hash}
        try:
            return self.repository.create_item(item, None, None, event,
                                               key_hash, request_hash)
        except IdempotencyConflict:
            self.repository.audit(self._audit(principal.subject_id, "remember_learning",
                item.item_id, "denied", "idempotency_key_payload_conflict", now))
            raise

    def review_learning(self, credential: str, item_id: str, expected_version_no: int,
                        decision: str, assessed_competencies: list[str],
                        evidence_ids: list[str], feedback: str,
                        rationale: str, now=None) -> dict:
        reviewer = self._principal(credential, now)
        if "learning:review" not in reviewer.scopes:
            raise AccessDenied("academic_reviewer_scope_required")
        if type(expected_version_no) is not int or expected_version_no < 1:
            raise ValueError("expected_version_no must be a positive integer")
        if decision not in {"approved", "needs_revision", "rejected"}:
            raise ValueError("decision must be approved, needs_revision, or rejected")
        if (not isinstance(assessed_competencies, list) or not assessed_competencies
                or not isinstance(evidence_ids, list) or not evidence_ids
                or not isinstance(feedback, str) or not feedback.strip()
                or not isinstance(rationale, str) or not rationale.strip()):
            raise ValueError("competencies, evidence, feedback, and rationale are required")
        item = self.repository.get_item(reviewer.subject_id, item_id)
        if item is None or item.item_type != "learning":
            raise AccessDenied("resource unavailable")
        if item.version_no != expected_version_no:
            raise ValueError("learning item changed; review the current version")
        record = item.content
        allowed_competencies = set(record.get("competencies", []))
        allowed_evidence = {v["evidence_id"] for v in record.get("evidence", [])}
        if not set(assessed_competencies) <= allowed_competencies:
            raise ValueError("review competencies must belong to the learner record")
        if not set(evidence_ids) <= allowed_evidence:
            raise ValueError("review evidence must reference submitted evidence")
        grants = self.repository.active_grants(reviewer.subject_id, item_id, parse_time(now))
        if reviewer.subject_id == item.owner_principal_id or not authorize(
                reviewer, item.resource(), "review", grants, now).allowed:
            self.repository.audit(self._audit(reviewer.subject_id, "review_learning", item_id,
                "denied", "review_acl_required", now))
            raise AccessDenied("authorized reviewer ACL required")
        review = {"review_id": str(uuid4()), "item_id": item_id,
            "owner_principal_id": item.owner_principal_id,
            "reviewer_principal_id": reviewer.subject_id,
            "reviewed_version_no": expected_version_no, "decision": decision,
            "assessed_competencies": list(dict.fromkeys(assessed_competencies)),
            "evidence_ids": list(dict.fromkeys(evidence_ids)),
            "feedback": feedback.strip(), "rationale": rationale.strip(),
            "reviewed_at": parse_time(now).isoformat()}
        review["audit_event"] = self._audit(reviewer.subject_id, "review_learning",
            item_id, "recorded", "authorized_academic_review", now)
        review["audit_event"]["metadata"] = {"review_id": review["review_id"],
            "reviewed_version_no": expected_version_no, "decision": decision}
        return self.repository.create_learning_review(review)

    def learning_reviews(self, credential: str, item_id: str, now=None) -> list[dict]:
        principal = self._principal(credential, now)
        item = self.read_item(credential, item_id, now)
        if item.item_type != "learning":
            raise ValueError("item is not a learning record")
        return self.repository.learning_reviews(principal.subject_id, item_id)

    def read_item(self, credential: str, item_id: str, now=None) -> MemoryItem:
        principal = self._principal(credential, now)
        item = self.repository.get_item(principal.subject_id, item_id)
        if item is None:
            self.repository.audit(self._audit(principal.subject_id, "read", item_id,
                                              "denied", "not_found_or_not_authorized", now))
            raise AccessDenied("resource unavailable")
        at = parse_time(now)
        if item.expires_at and at >= parse_time(item.expires_at):
            self.repository.audit(self._audit(principal.subject_id, "read", item_id,
                                              "denied", "item_expired", now))
            raise AccessDenied("resource unavailable")
        grants = self.repository.active_grants(principal.subject_id, item_id, at)
        decision = authorize(principal, item.resource(), "read", grants, now)
        if not decision.allowed:
            self.repository.audit(self._audit(principal.subject_id, "read", item_id,
                                              "denied", decision.reason_code, now))
            raise AccessDenied("resource unavailable")
        self.repository.audit(self._audit(principal.subject_id, "read", item_id,
                                          "allowed", decision.reason_code, now))
        return item

    def get_history(self, credential: str, item_id: str, now=None) -> list[dict]:
        self.read_item(credential, item_id, now)
        principal = self._principal(credential, now)
        history = self.repository.history(principal.subject_id, item_id)
        self.repository.audit(self._audit(principal.subject_id, "read_versions", item_id,
                                          "allowed", "authorized_scope_only", now))
        return history

    def search(self, credential: str, query: str, limit: int = 20, now=None) -> list[MemoryItem]:
        principal = self._principal(credential, now)
        if not query.strip():
            return []
        bounded_limit = max(1, min(int(limit), 100))
        items = self.repository.search(principal.subject_id, query, bounded_limit)
        at = parse_time(now)
        output = []
        for item in items:
            if item.expires_at and at >= parse_time(item.expires_at):
                continue
            grants = self.repository.active_grants(principal.subject_id, item.item_id, at)
            decision = authorize(principal, item.resource(), "read", grants, now)
            if decision.allowed:
                output.append(item)
        self.repository.audit(self._audit(principal.subject_id, "search", None,
                                          "allowed", "authorized_scope_only", now))
        return output

    def append_version(self, credential: str, item_id: str, content: dict,
                       reason: str, now=None) -> MemoryItem:
        principal = self._principal(credential, now)
        item = self.repository.get_item(principal.subject_id, item_id)
        if item is None:
            self.repository.audit(self._audit(principal.subject_id, "update", item_id,
                                              "denied", "not_found_or_not_authorized", now))
            raise AccessDenied("resource unavailable")
        if item.expires_at and parse_time(now) >= parse_time(item.expires_at):
            raise AccessDenied("resource unavailable")
        grants = self.repository.active_grants(principal.subject_id, item_id, parse_time(now))
        decision = authorize(principal, item.resource(), "update", grants, now)
        if not decision.allowed:
            self.repository.audit(self._audit(principal.subject_id, "update", item_id,
                                              "denied", decision.reason_code, now))
            raise AccessDenied("resource unavailable")
        if not isinstance(content, dict) or not reason.strip():
            raise ValueError("object content and change reason are required")
        stamp = parse_time(now).isoformat()
        copied = deepcopy(content)
        if item.item_type == "learning":
            copied = self._normalize_learning_revision(principal.subject_id, content, stamp)
        body = json.dumps(copied, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        version = {"version_id": str(uuid4()), "version_no": item.version_no + 1,
                   "title": item.title, "content": copied,
                   "content_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
                   "created_at": stamp, "created_by": principal.subject_id,
                   "reason": reason.strip(), "sources": deepcopy(item.sources)}
        event = self._audit(principal.subject_id, "append_version", item_id,
                            "recorded", "individual_owner_scope", now)
        updated = self.repository.append_version(principal.subject_id, item_id, version, event)
        if updated is None:
            raise AccessDenied("resource unavailable")
        return updated

    @classmethod
    def _normalize_learning_revision(cls, principal_id: str, content: dict,
                                     recorded_at: str) -> dict:
        if content.get("record_schema_version") != 1:
            raise ValueError("learning revision requires record_schema_version 1")
        required = {"modules", "competencies", "activities", "assessments", "evidence", "self_report"}
        if not required <= set(content) or set(content) - (required | {"record_schema_version", "feedback"}):
            raise ValueError("learning revision must preserve the learning record schema")
        assessments = content["assessments"]
        if not isinstance(assessments, list):
            raise ValueError("assessments must be a list")
        claimed_assessments = []
        for entry in assessments:
            if not isinstance(entry, dict):
                raise ValueError("assessment entries must be objects")
            claimed_assessments.append(entry.get("self_report", entry))
        raw = {key: deepcopy(content[key]) for key in required}
        raw["assessments"] = claimed_assessments
        raw["feedback"] = deepcopy(content.get("feedback", []))
        normalized = cls._learning_payload(raw, principal_id, recorded_at)
        return normalized

    def propose_shared_memory(self, credential: str, item_id: str,
                              recipient_principal_id: str, purpose: str,
                              collaboration_ref: str, proposed_until: str,
                              now=None) -> dict:
        principal = self._principal(credential, now)
        item = self.repository.get_item(principal.subject_id, item_id)
        if item is None or item.owner_principal_id != principal.subject_id:
            self.repository.audit(self._audit(principal.subject_id, "propose_share", item_id,
                                              "denied", "not_found_or_not_owner", now))
            raise AccessDenied("resource unavailable")
        if item.expires_at and parse_time(now) >= parse_time(item.expires_at):
            raise AccessDenied("resource unavailable")
        if item.classification in {"RESTRICTED", "SECRET_REFERENCE"}:
            raise AccessDenied("classification_restricted")
        if not recipient_principal_id or recipient_principal_id == principal.subject_id:
            raise ValueError("a different recipient principal is required")
        if not purpose.strip() or not collaboration_ref.strip():
            raise ValueError("purpose and collaboration_ref are required")
        until = parse_time(proposed_until)
        at = parse_time(now)
        if until <= at or (item.expires_at and until > parse_time(item.expires_at)):
            raise ValueError("proposal expiry must be future and no later than item expiry")
        event = self._audit(principal.subject_id, "propose_share", item_id,
                            "recorded", "pending_review_no_acl_created", now)
        proposal = {"proposal_id": str(uuid4()), "item_id": item_id,
                    "owner_principal_id": principal.subject_id,
                    "proposer_principal_id": principal.subject_id,
                    "recipient_principal_id": recipient_principal_id,
                    "purpose": purpose.strip(), "collaboration_ref": collaboration_ref.strip(),
                    "proposed_until": until.isoformat(), "state": "pending",
                    "created_at": at.isoformat(), "audit_event": event}
        return self.repository.propose_share(proposal)

    @staticmethod
    def _validated_expiry(expires_at: str | None, now=None) -> str | None:
        if expires_at is None:
            return None
        expiry = parse_time(expires_at)
        if expiry <= parse_time(now):
            raise ValueError("expires_at must be in the future")
        return expiry.isoformat()
