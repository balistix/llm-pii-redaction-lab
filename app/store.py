from __future__ import annotations

import secrets
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class TokenRecord:
    placeholder: str
    type: str
    original_hash: str
    encrypted_value: str


@dataclass(frozen=True)
class AuditRecord:
    audit_id: str
    salt: str
    expires_at: float
    tokens: dict[str, TokenRecord]


class AuditStore:
    def __init__(self, ttl_seconds: int):
        self.ttl_seconds = ttl_seconds
        self._records: dict[str, AuditRecord] = {}

    def create(self, tokens: dict[str, TokenRecord], *, salt: str) -> AuditRecord:
        self.purge_expired()
        audit_id = secrets.token_urlsafe(24)
        record = AuditRecord(
            audit_id=audit_id,
            salt=salt,
            expires_at=time.time() + self.ttl_seconds,
            tokens=tokens,
        )
        self._records[audit_id] = record
        return record

    def get(self, audit_id: str) -> AuditRecord | None:
        record = self._records.get(audit_id)
        if record is None:
            return None
        if record.expires_at <= time.time():
            del self._records[audit_id]
            return None
        return record

    def purge_expired(self) -> None:
        now = time.time()
        expired = [audit_id for audit_id, record in self._records.items() if record.expires_at <= now]
        for audit_id in expired:
            del self._records[audit_id]
