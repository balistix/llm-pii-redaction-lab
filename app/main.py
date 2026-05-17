from __future__ import annotations

import re
import secrets
from collections import Counter

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

from app.config import settings
from app.detectors import Detection, detect_pii, placeholder_for
from app.metrics import Metrics
from app.security import constant_time_equal, decrypt_value, encrypt_value, hmac_original
from app.store import AuditStore, TokenRecord


# Keep this in sync with app.detectors.placeholder_for prefixes.
PLACEHOLDER_RE = re.compile(r"<(?:EMAIL|PHONE|CARD|MYIC)_\d+(?::\d{4})?>")
MAX_TEXT_SIZE = 100_000


class RedactRequest(BaseModel):
    text: str
    policies: list[str] | None = None


class TokenResponse(BaseModel):
    placeholder: str
    type: str


class RedactResponse(BaseModel):
    redacted_text: str
    tokens: list[TokenResponse]
    audit_id: str


class RevealRequest(BaseModel):
    text_with_placeholders: str
    audit_id: str


class RevealResponse(BaseModel):
    restored_text: str


def redact_handler(request: RedactRequest, store: AuditStore, metrics: Metrics) -> RedactResponse:
    if len(request.text) > MAX_TEXT_SIZE:
        raise HTTPException(status_code=413, detail="text too large")

    if request.policies:
        unknown = [policy for policy in request.policies if policy != "default"]
        if unknown:
            raise HTTPException(status_code=400, detail=f"unknown policies: {', '.join(unknown)}")

    detections = detect_pii(request.text)
    stable: dict[tuple[str, str], str] = {}
    type_counts: Counter[str] = Counter()
    token_records: dict[str, TokenRecord] = {}
    token_responses: dict[str, TokenResponse] = {}

    pieces: list[str] = []
    cursor = 0
    pending: list[tuple[Detection, str]] = []

    for detection in detections:
        key = (detection.type, detection.original)
        if key not in stable:
            type_counts[detection.type] += 1
            stable[key] = placeholder_for(detection.type, type_counts[detection.type], detection.display_suffix)
        pending.append((detection, stable[key]))

    for detection, placeholder in pending:
        pieces.append(request.text[cursor:detection.start])
        pieces.append(placeholder)
        cursor = detection.end
    pieces.append(request.text[cursor:])

    salt = _new_salt_for_hashing()
    key = settings.get_encryption_key()
    for detection, placeholder in pending:
        original_hash = hmac_original(detection.original, secret=settings.audit_hmac_secret, salt=salt)
        token_records[placeholder] = TokenRecord(
            placeholder=placeholder,
            type=detection.type,
            original_hash=original_hash,
            encrypted_value=encrypt_value(detection.original, key),
        )
        token_responses[placeholder] = TokenResponse(
            placeholder=placeholder,
            type=detection.type,
        )

    record = store.create(token_records, salt=salt)

    unique_tokens = list(token_responses.values())
    metrics.record_redact(Counter(token.type for token in unique_tokens), len(unique_tokens))
    return RedactResponse(redacted_text="".join(pieces), tokens=unique_tokens, audit_id=record.audit_id)


def reveal_handler(request: RevealRequest, store: AuditStore, metrics: Metrics) -> RevealResponse:
    record = store.get(request.audit_id)
    if record is None:
        metrics.record_reveal_failure()
        raise HTTPException(status_code=404, detail="unknown or expired audit_id")

    placeholders = set(PLACEHOLDER_RE.findall(request.text_with_placeholders))
    unknown = sorted(placeholder for placeholder in placeholders if placeholder not in record.tokens)
    if unknown:
        metrics.record_reveal_failure()
        raise HTTPException(status_code=400, detail="text contains placeholders that do not belong to audit_id")

    key = settings.get_encryption_key()
    restored_values: dict[str, str] = {}
    for placeholder in placeholders:
        token = record.tokens[placeholder]
        original = decrypt_value(token.encrypted_value, key)
        original_hash = hmac_original(original, secret=settings.audit_hmac_secret, salt=record.salt)
        if not constant_time_equal(original_hash, token.original_hash):
            metrics.record_reveal_failure()
            raise HTTPException(status_code=500, detail="stored value does not match audit record")
        restored_values[placeholder] = original

    restored = request.text_with_placeholders
    for placeholder in sorted(placeholders, key=len, reverse=True):
        restored = restored.replace(placeholder, restored_values[placeholder])

    metrics.record_reveal_success()
    return RevealResponse(restored_text=restored)


def metrics_handler(metrics: Metrics) -> dict[str, object]:
    return metrics.snapshot()


def create_app() -> FastAPI:
    app = FastAPI(title="PII Redaction Microservice")
    app.state.store = AuditStore(ttl_seconds=settings.mapping_ttl_seconds)
    app.state.metrics = Metrics()

    app.post("/redact", response_model=RedactResponse)(redact_endpoint)
    app.post("/reveal", response_model=RevealResponse)(reveal_endpoint)
    app.get("/metrics")(metrics_endpoint)

    return app


def redact_endpoint(body: RedactRequest, request: Request) -> RedactResponse:
    return redact_handler(body, request.app.state.store, request.app.state.metrics)


def reveal_endpoint(body: RevealRequest, request: Request) -> RevealResponse:
    return reveal_handler(body, request.app.state.store, request.app.state.metrics)


def metrics_endpoint(request: Request) -> dict[str, object]:
    return metrics_handler(request.app.state.metrics)


def _new_salt_for_hashing() -> str:
    return secrets.token_urlsafe(16)


app = create_app()
