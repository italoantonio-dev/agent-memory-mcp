"""DB-API PostgreSQL repository. Inject a managed connection factory; no secrets here."""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime
import json
from typing import Callable, Iterator
from uuid import uuid4

from .auth import ACLGrant
from .service import IdempotencyConflict, MemoryItem


class InMemoryRepository:
    """Synthetic test double; data is process-local and never persistent."""
    def __init__(self, grants=()):
        self.items: dict[str, MemoryItem] = {}
        self.grants = list(grants)
        self.audit_events: list[dict] = []
        self.idempotency: dict[tuple[str, str], tuple[str, str]] = {}
        self.learning_review_rows: list[dict] = []

    def create_item(self, item, experience_type, task_ref, audit_event,
                    idempotency_key=None, request_hash=None):
        if idempotency_key is not None:
            key = (item.owner_principal_id, idempotency_key)
            prior = self.idempotency.get(key)
            if prior:
                prior_hash, prior_item_id = prior
                if prior_hash != request_hash:
                    raise IdempotencyConflict("idempotency key already used for a different request")
                self.audit_events.append({**deepcopy(audit_event),
                    "action": "remember_learning_replay", "resource_id": prior_item_id,
                    "reason_code": "same_request_replayed"})
                return deepcopy(self.items[prior_item_id])
            self.idempotency[key] = (request_hash, item.item_id)
        self.items[item.item_id] = deepcopy(item)
        self.audit_events.append(deepcopy(audit_event))
        return deepcopy(item)

    def get_item(self, principal_id, item_id):
        item = self.items.get(item_id)
        return deepcopy(item) if item and (not item.expires_at or datetime.now().astimezone() < datetime.fromisoformat(item.expires_at)) and (item.owner_principal_id == principal_id or any(
            g.resource_id == item_id and g.subject_id == principal_id for g in self.grants)) else None

    def search(self, principal_id, query, limit):
        q = query.casefold()
        found = [i for i in self.items.values() if (not i.expires_at or datetime.now().astimezone() < datetime.fromisoformat(i.expires_at)) and q in (i.title + " " + json.dumps(i.content)).casefold()
                 and (i.owner_principal_id == principal_id or any(
                     g.resource_id == i.item_id and g.subject_id == principal_id for g in self.grants))]
        return deepcopy(found[:limit])

    def append_version(self, principal_id, item_id, version, audit_event):
        item = self.items.get(item_id)
        if item is None or item.owner_principal_id != principal_id:
            return None
        item.versions.append(deepcopy(version))
        item.version_no = version["version_no"]
        item.content = dict(version["content"])
        item.content_sha256 = version["content_sha256"]
        self.audit_events.append(deepcopy(audit_event))
        return deepcopy(item)

    def active_grants(self, principal_id, item_id, at: datetime):
        return [g for g in self.grants if g.resource_id == item_id and g.subject_id == principal_id]

    def history(self, principal_id, item_id):
        item = self.get_item(principal_id, item_id)
        return deepcopy(item.versions) if item else []

    def propose_share(self, proposal):
        # Synthetic repository records proposals separately; it never creates ACL grants.
        self.proposals = getattr(self, "proposals", [])
        self.proposals.append(deepcopy(proposal))
        return deepcopy(proposal)

    def audit(self, event):
        self.audit_events.append(dict(event))

    def create_learning_review(self, review):
        public = {key: deepcopy(value) for key, value in review.items() if key != "audit_event"}
        self.learning_review_rows.append(public)
        self.audit_events.append(deepcopy(review["audit_event"]))
        return deepcopy(public)

    def learning_reviews(self, principal_id, item_id):
        item = self.get_item(principal_id, item_id)
        if item is None:
            return []
        return deepcopy([row for row in self.learning_review_rows if row["item_id"] == item_id])


class PostgresMemoryRepository:
    """PostgreSQL implementation; migration remains draft and is not auto-run."""
    def __init__(self, connection_factory: Callable[[], object]):
        self.connection_factory = connection_factory

    @contextmanager
    def _session(self, principal_id: str) -> Iterator[object]:
        connection = self.connection_factory()
        cursor = None
        try:
            with connection:
                cursor = connection.cursor()
                # Called only by trusted service code after IdP verification.
                cursor.execute("SELECT set_config('app.principal_id', %s, true)", (principal_id,))
                yield cursor
        finally:
            if cursor is not None:
                cursor.close()
            connection.close()

    @staticmethod
    def _mapping(cursor, row):
        if row is None:
            return None
        if hasattr(row, "keys"):
            return dict(row)
        return dict(zip([column[0] for column in cursor.description], row))

    @staticmethod
    def _json(value):
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    @staticmethod
    def _insert_audit(cursor, event):
        cursor.execute("""
            INSERT INTO memory.audit_events
              (audit_event_id, actor_principal_id, action, resource_type, resource_id,
               outcome, reason_code, correlation_id, metadata, occurred_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
        """, (str(uuid4()), event["actor_principal_id"], event["action"],
              event["resource_type"], event["resource_id"], event["outcome"],
              event["reason_code"], None,
              PostgresMemoryRepository._json(event.get("metadata", {})), event["occurred_at"]))

    def create_item(self, item: MemoryItem, experience_type: str, task_ref: str | None,
                    audit_event: dict, idempotency_key: str | None = None,
                    request_hash: str | None = None) -> MemoryItem:
        replay_item_id = None
        with self._session(item.owner_principal_id) as cursor:
            if idempotency_key is not None:
                cursor.execute("""INSERT INTO memory.memory_idempotency_keys
                    (owner_principal_id,idempotency_key_sha256,request_sha256,item_id,created_at)
                    VALUES (%s,%s,%s,%s,%s)
                    ON CONFLICT (owner_principal_id,idempotency_key_sha256) DO NOTHING
                    RETURNING item_id""", (item.owner_principal_id, idempotency_key, request_hash,
                     item.item_id, item.created_at))
                reservation = self._mapping(cursor, cursor.fetchone())
                if reservation is None:
                    cursor.execute("""SELECT request_sha256,item_id FROM memory.memory_idempotency_keys
                        WHERE owner_principal_id=%s AND idempotency_key_sha256=%s""",
                        (item.owner_principal_id, idempotency_key))
                    prior = self._mapping(cursor, cursor.fetchone())
                    if prior is None:
                        raise RuntimeError("idempotency reservation could not be read")
                    if prior["request_sha256"].strip() != request_hash:
                        raise IdempotencyConflict("idempotency key already used for a different request")
                    replay_item_id = str(prior["item_id"])
                    replay_event = {**audit_event, "action": "remember_learning_replay",
                                    "resource_id": replay_item_id,
                                    "reason_code": "same_request_replayed"}
                    self._insert_audit(cursor, replay_event)
            if replay_item_id is not None:
                pass
            else:
                cursor.execute("""SELECT space_id FROM memory.memory_spaces
                                  WHERE owner_principal_id=%s AND space_type=%s""",
                               (item.owner_principal_id, item.space_type))
                row = self._mapping(cursor, cursor.fetchone())
                space_id = row["space_id"] if row else str(uuid4())
                if row is None:
                    cursor.execute("""INSERT INTO memory.memory_spaces
                        (space_id, owner_principal_id, space_type, classification)
                        VALUES (%s, %s, %s, %s)""",
                        (space_id, item.owner_principal_id, item.space_type, item.classification))
                cursor.execute("""INSERT INTO memory.memory_items
                    (item_id, space_id, owner_principal_id, item_type, classification,
                     validation_state, current_version_no, created_by_principal_id,
                     created_at, updated_at, expires_at)
                    VALUES (%s,%s,%s,%s,%s,%s,1,%s,%s,%s,%s)""",
                    (item.item_id, space_id, item.owner_principal_id, item.item_type,
                     item.classification, item.validation_state, item.owner_principal_id,
                     item.created_at, item.created_at, item.expires_at))
                version = item.versions[0]
                version_id = str(uuid4())
                cursor.execute("""INSERT INTO memory.memory_item_versions
                    (version_id,item_id,owner_principal_id,version_no,title,content,
                     content_sha256,change_reason,created_by_principal_id,created_at)
                    VALUES (%s,%s,%s,1,%s,%s::jsonb,%s,%s,%s,%s)""",
                    (version_id, item.item_id, item.owner_principal_id, item.title,
                     self._json(version["content"]), item.content_sha256,
                     version["reason"], item.owner_principal_id, item.created_at))
                if experience_type is not None:
                    cursor.execute("""INSERT INTO memory.memory_experiences
                        (experience_id,item_id,version_id,owner_principal_id,experience_type,
                         occurred_at,task_ref,outcome,created_by_principal_id,created_at)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s)""",
                        (str(uuid4()), item.item_id, version_id, item.owner_principal_id,
                         experience_type, item.occurred_at, task_ref,
                         self._json(item.content.get("outcome", {})), item.owner_principal_id,
                         item.created_at))
                for source in item.sources:
                    source_id = str(uuid4())
                    cursor.execute("""INSERT INTO memory.memory_sources
                        (source_id,owner_principal_id,source_type,source_uri,source_title,
                         license_or_terms,source_sha256,classification,created_by_principal_id)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                        (source_id, item.owner_principal_id, source.get("source_type", "other"),
                         source.get("uri"), source.get("title"), source.get("license_or_terms"),
                         source.get("sha256"), source.get("classification", item.classification),
                         item.owner_principal_id))
                    cursor.execute("""INSERT INTO memory.memory_source_links
                        (source_link_id,version_id,item_id,owner_principal_id,source_id,relationship)
                        VALUES (%s,%s,%s,%s,%s,%s)""",
                        (str(uuid4()), version_id, item.item_id, item.owner_principal_id,
                         source_id, source.get("relationship", "supports")))
                self._insert_audit(cursor, audit_event)
        return self.get_item(item.owner_principal_id, replay_item_id) if replay_item_id else item

    def get_item(self, principal_id: str, item_id: str) -> MemoryItem | None:
        with self._session(principal_id) as cursor:
            cursor.execute("""SELECT i.item_id, i.owner_principal_id, s.space_type,
                i.item_type, i.classification, i.validation_state, i.current_version_no,
                i.created_at, i.expires_at, v.title, v.content, v.content_sha256,
                v.created_at AS version_created_at, v.version_id
                FROM memory.memory_items i
                JOIN memory.memory_spaces s USING (space_id, owner_principal_id)
                JOIN memory.memory_item_versions v ON v.item_id=i.item_id
                     AND v.owner_principal_id=i.owner_principal_id
                     AND v.version_no=i.current_version_no
                WHERE i.item_id=%s""", (item_id,))
            row = self._mapping(cursor, cursor.fetchone())
            if row is None:
                return None
            content = row["content"] if isinstance(row["content"], dict) else json.loads(row["content"])
            cursor.execute("""SELECT src.source_type, src.source_uri AS uri, src.source_title AS title,
                src.license_or_terms, src.source_sha256 AS sha256, src.classification,
                link.relationship FROM memory.memory_source_links link
                JOIN memory.memory_sources src USING (source_id)
                WHERE link.item_id=%s AND link.version_id=%s""",
                (item_id, row["version_id"]))
            sources = [self._mapping(cursor, source) for source in cursor.fetchall()]
            return MemoryItem(str(row["item_id"]), row["owner_principal_id"], row["space_type"],
                row["item_type"], row["classification"], row["validation_state"], row["title"],
                content, row["content_sha256"].strip(), row["current_version_no"],
                row["created_at"].isoformat(), sources,
                [{"version_no": row["current_version_no"], "version_id": str(row["version_id"]),
                  "content": content, "created_at": row["version_created_at"].isoformat()}],
                None, row["expires_at"].isoformat() if row["expires_at"] else None)

    def search(self, principal_id: str, query: str, limit: int) -> list[MemoryItem]:
        with self._session(principal_id) as cursor:
            cursor.execute("""SELECT i.item_id FROM memory.memory_items i
                JOIN memory.memory_item_versions v ON v.item_id=i.item_id
                     AND v.owner_principal_id=i.owner_principal_id
                     AND v.version_no=i.current_version_no
                WHERE i.validation_state NOT IN ('rejected','archived','superseded')
                  AND to_tsvector('simple', coalesce(v.title,'') || ' ' || v.content::text)
                      @@ plainto_tsquery('simple', %s)
                ORDER BY ts_rank(to_tsvector('simple', coalesce(v.title,'') || ' ' || v.content::text),
                                 plainto_tsquery('simple', %s)) DESC
                LIMIT %s""", (query, query, limit))
            ids = [str(row["item_id"]) for row in cursor.fetchall()]
        return [item for item_id in ids if (item := self.get_item(principal_id, item_id)) is not None]

    def append_version(self, principal_id: str, item_id: str, version: dict,
                       audit_event: dict) -> MemoryItem | None:
        with self._session(principal_id) as cursor:
            cursor.execute("""SELECT i.current_version_no,i.owner_principal_id
                              FROM memory.memory_items i WHERE i.item_id=%s FOR UPDATE""", (item_id,))
            row = self._mapping(cursor, cursor.fetchone())
            if row is None:
                return None
            next_no, owner_id = row["current_version_no"] + 1, row["owner_principal_id"]
            # Read the title in a new statement so it sees the version committed
            # while this transaction waited for the row lock.
            cursor.execute("""SELECT title FROM memory.memory_item_versions
                              WHERE item_id=%s AND version_no=%s""",
                           (item_id, row["current_version_no"]))
            title_row = self._mapping(cursor, cursor.fetchone())
            title = title_row["title"] if title_row else None
            cursor.execute("""SELECT source_id,relationship FROM memory.memory_source_links
                WHERE item_id=%s AND version_id=(SELECT version_id
                  FROM memory.memory_item_versions WHERE item_id=%s AND version_no=%s)""",
                (item_id, item_id, next_no - 1))
            prior_sources = cursor.fetchall()
            body = self._json(version["content"])
            cursor.execute("""INSERT INTO memory.memory_item_versions
                (version_id,item_id,owner_principal_id,version_no,title,content,
                 content_sha256,change_reason,created_by_principal_id,created_at)
                VALUES (%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s,%s)""",
                (version["version_id"], item_id, owner_id, next_no, title, body,
                 version["content_sha256"], version["reason"], principal_id,
                 version["created_at"]))
            for source in prior_sources:
                cursor.execute("""INSERT INTO memory.memory_source_links
                    (source_link_id,version_id,item_id,owner_principal_id,source_id,relationship)
                    VALUES (%s,%s,%s,%s,%s,%s)""",
                    (str(uuid4()), version["version_id"], item_id, owner_id,
                     source["source_id"], source["relationship"]))
            cursor.execute("""UPDATE memory.memory_items SET current_version_no=%s,
                updated_at=%s WHERE item_id=%s""", (next_no, version["created_at"], item_id))
            self._insert_audit(cursor, audit_event)
        return self.get_item(principal_id, item_id)

    def active_grants(self, principal_id: str, item_id: str, at: datetime) -> list[ACLGrant]:
        with self._session(principal_id) as cursor:
            cursor.execute("""SELECT item_id,subject_principal_id,action,effect,valid_from,
                valid_until,grantor_principal_id,revoked_at,purpose,collaboration_ref
                FROM memory.memory_acl WHERE item_id=%s AND subject_principal_id=%s
                  AND revoked_at IS NULL AND valid_from<=%s AND valid_until>%s""",
                (item_id, principal_id, at, at))
            return [ACLGrant(str(r["item_id"]), r["subject_principal_id"], r["action"],
                             r["effect"], r["valid_from"], r["valid_until"],
                             r["grantor_principal_id"], r["revoked_at"], r["purpose"],
                             r["collaboration_ref"])
                    for r in cursor.fetchall()]

    def history(self, principal_id: str, item_id: str) -> list[dict]:
        with self._session(principal_id) as cursor:
            cursor.execute("""SELECT version_id,version_no,title,content,content_sha256,
                change_reason,created_by_principal_id,created_at
                FROM memory.memory_item_versions WHERE item_id=%s ORDER BY version_no""",
                (item_id,))
            rows = [self._mapping(cursor, row) for row in cursor.fetchall()]
            return [{"version_id": str(r["version_id"]), "version_no": r["version_no"],
                     "title": r["title"],
                     "content": r["content"] if isinstance(r["content"], dict) else json.loads(r["content"]),
                     "content_sha256": r["content_sha256"].strip(),
                     "reason": r["change_reason"], "created_by": r["created_by_principal_id"],
                     "created_at": r["created_at"].isoformat(),
                     "source_ids": self._version_source_ids(principal_id, item_id,
                                                             r["version_id"])} for r in rows]

    def _version_source_ids(self, principal_id: str, item_id: str, version_id: str):
        with self._session(principal_id) as cursor:
            cursor.execute("SELECT source_id FROM memory.memory_source_links "
                           "WHERE item_id=%s AND version_id=%s ORDER BY source_id",
                           (item_id, version_id))
            return [str(row["source_id"]) for row in cursor.fetchall()]

    def propose_share(self, proposal: dict) -> dict:
        with self._session(proposal["proposer_principal_id"]) as cursor:
            cursor.execute("""INSERT INTO memory.memory_share_proposals
                (proposal_id,item_id,owner_principal_id,proposer_principal_id,
                 recipient_principal_id,purpose,collaboration_ref,proposed_until,
                 state,created_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'pending',%s)
                RETURNING proposal_id,state,created_at""",
                (proposal["proposal_id"], proposal["item_id"], proposal["owner_principal_id"],
                 proposal["proposer_principal_id"], proposal["recipient_principal_id"],
                 proposal["purpose"], proposal["collaboration_ref"], proposal["proposed_until"],
                 proposal["created_at"]))
            row = self._mapping(cursor, cursor.fetchone())
            self._insert_audit(cursor, proposal["audit_event"])
        return {**proposal, "state": row["state"], "created_at": row["created_at"].isoformat()}

    def create_learning_review(self, review: dict) -> dict:
        with self._session(review["reviewer_principal_id"]) as cursor:
            cursor.execute("""INSERT INTO memory.memory_learning_reviews
                (review_id,item_id,owner_principal_id,reviewer_principal_id,
                 reviewed_version_no,decision,assessed_competencies,evidence_ids,
                 feedback,rationale,reviewed_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s,%s,%s)
                RETURNING review_id,reviewed_at""",
                (review["review_id"], review["item_id"], review["owner_principal_id"],
                 review["reviewer_principal_id"], review["reviewed_version_no"],
                 review["decision"], self._json(review["assessed_competencies"]),
                 self._json(review["evidence_ids"]), review["feedback"],
                 review["rationale"], review["reviewed_at"]))
            row = self._mapping(cursor, cursor.fetchone())
            self._insert_audit(cursor, review["audit_event"])
        return {key: value for key, value in review.items() if key != "audit_event"}

    def learning_reviews(self, principal_id: str, item_id: str) -> list[dict]:
        with self._session(principal_id) as cursor:
            cursor.execute("""SELECT review_id,item_id,owner_principal_id,
                reviewer_principal_id,reviewed_version_no,decision,assessed_competencies,
                evidence_ids,feedback,rationale,reviewed_at
                FROM memory.memory_learning_reviews WHERE item_id=%s
                ORDER BY reviewed_at,review_id""", (item_id,))
            rows = [self._mapping(cursor, row) for row in cursor.fetchall()]
        for row in rows:
            for key in ("assessed_competencies", "evidence_ids"):
                if isinstance(row[key], str):
                    row[key] = json.loads(row[key])
            row["review_id"] = str(row["review_id"])
            row["item_id"] = str(row["item_id"])
            if hasattr(row["reviewed_at"], "isoformat"):
                row["reviewed_at"] = row["reviewed_at"].isoformat()
        return rows

    def audit(self, event: dict) -> None:
        actor = event.get("actor_principal_id")
        with self._session(actor or "") as cursor:
            self._insert_audit(cursor, event)
