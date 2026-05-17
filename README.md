# PII Redaction Microservice

This is a side project for learning LLM safety infrastructure by building a small service that scrubs user input before it leaves for a third-party LLM provider. It exposes:

- `POST /redact` for replacing detected PII with placeholders.
- `POST /reveal` for restoring placeholders from server-side encrypted audit storage.
- `GET /metrics` for detector and reveal counters.

## Stack and design decision

This service uses a deliberately small stack: FastAPI for the HTTP API, Pydantic for request/response validation, pluggable regex detectors for the current prototype, an in-process TTL audit store, Fernet encryption for reversible values, and HMAC-SHA256 for integrity checks.

The stack is intentionally simple because the hard part of this system is not framework complexity. The important engineering risk is policy correctness: avoiding plaintext PII storage, encrypting the minimum reversible data needed for reveal, enforcing audit isolation, rejecting foreign placeholders, preventing accidental leakage through responses or metrics, and making detector trade-offs explicit.

For this learning implementation, the in-process store is enough to demonstrate TTL and audit ownership. In production, the same encrypted-storage design should move to a shared TTL store such as Redis so multiple service replicas can reveal against the same audit records. The service should store only placeholder metadata, per-audit salt, HMACs, and ciphertext, while encryption keys should come from a KMS or secret manager.

## Encrypted reveal model

This implementation intentionally does not persist plaintext PII. `/redact` stores audit-scoped placeholder metadata, a per-audit salt, HMACs of original values, and encrypted originals. `/reveal` takes only the placeholder-bearing text and `audit_id`:

```json
{
  "audit_id": "...",
  "text_with_placeholders": "Contact <EMAIL_1>"
}
```

The service verifies that each placeholder belongs to the `audit_id`, decrypts the stored ciphertext, and validates the decrypted value against the stored HMAC before substitution. This keeps reveal autonomous while avoiding plaintext storage. The trade-off is key management: compromise of the encryption key plus the audit store could reveal still-live PII, so TTL, KMS-backed keys, access control, and logging discipline matter.

## TTL

TTL means time to live. `PII_MAPPING_TTL_SECONDS` controls how long an audit record remains usable. After expiry, `/reveal` rejects the `audit_id`. In this design, TTL limits the lifetime of placeholder ownership, HMAC metadata, and encrypted originals; the service never keeps the original plaintext.

## Detector trade-offs

Regex detectors are intentionally bounded in this prototype. They are fast, easy to test, and predictable, but they miss many real-world PII forms and can over-redact ordinary text. Detector ordering matters because numeric patterns overlap, so credit cards and Malaysian ICs are evaluated before phone numbers.

Email-shaped tokens inside obvious triple-backtick code fences are not redacted. This is a deliberate precision choice for developer prompts where examples, configs, and tests often contain fake addresses that should not be corrupted.

Credit-card-shaped numbers are detected by shape, length, and Luhn validation, with all but the last four digits hidden in the placeholder. A production detector could add BIN-aware logic to reduce false positives further.

## Hashing vs storage liability

Hashes or HMACs are acceptable for audit comparison: if a caller later wants to verify that a value was redacted, it can submit the same value and compare the derived HMAC. Plain hashes are vulnerable to guessing for low-entropy values such as phone numbers and ICs, so this service uses HMAC with a server-side secret and per-audit salt.

Storing plaintext originals would be a liability because the redaction service would become a concentrated PII store. This implementation supports server-side reveal by storing reversible values only as ciphertext, validating decrypted values against HMACs, and retaining records for the shortest practical TTL.

## Running

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

## Testing

```bash
pytest
```

## Production considerations

- **Store backend**: Move from in-process dict to Redis with the same TTL semantics. Multi-replica deployments need a shared store.
- **Key management**: The Fernet encryption key should come from AWS KMS, GCP Secret Manager, or HashiCorp Vault in production, never from env vars.
- **Key rotation**: Support a grace period where the old key is accepted for decryption but not encryption for the duration of max TTL after rotation.
- **Detector library**: Package detectors as a plugin library clients can browse and selectively enable. New detectors should not require core framework changes.
- **Observability**: Add Prometheus metrics endpoint and structured logging with correlation IDs for audit trails.
- **Rate limiting**: Add per-client rate limits on `/redact` and `/reveal` to prevent abuse.
