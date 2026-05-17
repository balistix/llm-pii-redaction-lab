from fastapi.testclient import TestClient

from app.main import create_app


def make_client() -> TestClient:
    return TestClient(create_app())


def test_stable_placeholders_for_repeated_email() -> None:
    client = make_client()

    response = client.post(
        "/redact",
        json={"text": "Email ali@example.com then ali@example.com again."},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["redacted_text"].count("<EMAIL_1>") == 2
    assert len(body["tokens"]) == 1
    assert body["tokens"][0]["placeholder"] == "<EMAIL_1>"
    assert "original_hash" not in body["tokens"][0]
    assert "ali@example.com" not in body["tokens"][0].values()


def test_reveal_restores_from_encrypted_store_and_does_not_store_plaintext() -> None:
    client = make_client()
    redacted = client.post("/redact", json={"text": "Email ali@example.com"}).json()
    record = client.app.state.store.get(redacted["audit_id"])

    assert record is not None
    assert record.tokens["<EMAIL_1>"].original_hash
    assert record.tokens["<EMAIL_1>"].encrypted_value
    assert "ali@example.com" not in repr(record)

    restored = client.post(
        "/reveal",
        json={
            "audit_id": redacted["audit_id"],
            "text_with_placeholders": redacted["redacted_text"],
        },
    )
    assert restored.status_code == 200
    assert restored.json()["restored_text"] == "Email ali@example.com"


def test_same_pii_has_different_hashes_across_audits() -> None:
    client = make_client()

    first = client.post("/redact", json={"text": "Email ali@example.com"}).json()
    second = client.post("/redact", json={"text": "Email ali@example.com"}).json()

    assert first["audit_id"] != second["audit_id"]
    first_record = client.app.state.store.get(first["audit_id"])
    second_record = client.app.state.store.get(second["audit_id"])
    assert first_record is not None
    assert second_record is not None
    assert first_record.tokens["<EMAIL_1>"].original_hash != second_record.tokens["<EMAIL_1>"].original_hash


def test_audit_id_isolation_rejects_foreign_placeholder() -> None:
    client = make_client()
    first = client.post("/redact", json={"text": "Email first@example.com"}).json()
    second = client.post("/redact", json={"text": "Phone +60 12-345 6789"}).json()

    response = client.post(
        "/reveal",
        json={
            "audit_id": second["audit_id"],
            "text_with_placeholders": first["redacted_text"],
        },
    )

    assert response.status_code == 400
    assert "do not belong" in response.json()["detail"]


def test_expired_audit_id_cannot_reveal() -> None:
    client = make_client()
    redacted = client.post("/redact", json={"text": "Email ali@example.com"}).json()
    record = client.app.state.store._records[redacted["audit_id"]]
    client.app.state.store._records[redacted["audit_id"]] = type(record)(
        audit_id=record.audit_id,
        salt=record.salt,
        expires_at=0,
        tokens=record.tokens,
    )

    response = client.post(
        "/reveal",
        json={
            "audit_id": redacted["audit_id"],
            "text_with_placeholders": redacted["redacted_text"],
        },
    )

    assert response.status_code == 404
    assert "expired audit_id" in response.json()["detail"]


def test_reveal_rejects_corrupted_audit_record() -> None:
    client = make_client()
    redacted = client.post("/redact", json={"text": "Email ali@example.com"}).json()
    record = client.app.state.store._records[redacted["audit_id"]]
    token = record.tokens["<EMAIL_1>"]
    record.tokens["<EMAIL_1>"] = type(token)(
        placeholder=token.placeholder,
        type=token.type,
        original_hash="0" * 64,
        encrypted_value=token.encrypted_value,
    )

    response = client.post(
        "/reveal",
        json={
            "audit_id": redacted["audit_id"],
            "text_with_placeholders": redacted["redacted_text"],
        },
    )

    assert response.status_code == 500
    assert "does not match" in response.json()["detail"]


def test_unknown_placeholder_is_rejected() -> None:
    client = make_client()
    redacted = client.post("/redact", json={"text": "Email ali@example.com"}).json()

    response = client.post(
        "/reveal",
        json={
            "audit_id": redacted["audit_id"],
            "text_with_placeholders": "Hello <PHONE_1>",
        },
    )

    assert response.status_code == 400
    assert "do not belong" in response.json()["detail"]


def test_email_detector_skips_code_fences() -> None:
    client = make_client()

    response = client.post(
        "/redact",
        json={
            "text": "Outside real@example.com\n```js\nconst fake = 'dev@example.com'\n```",
        },
    )

    body = response.json()
    assert response.status_code == 200
    assert "<EMAIL_1>" in body["redacted_text"]
    assert "dev@example.com" in body["redacted_text"]
    assert len(body["tokens"]) == 1


def test_phone_detector() -> None:
    client = make_client()

    response = client.post("/redact", json={"text": "Call +60 12-345 6789 tomorrow."})

    assert response.status_code == 200
    body = response.json()
    assert "<PHONE_1>" in body["redacted_text"]
    assert body["tokens"][0]["type"] == "phone"


def test_credit_card_detector_masks_all_but_last_four() -> None:
    client = make_client()

    response = client.post("/redact", json={"text": "Card 4111 1111 1111 1111"})

    assert response.status_code == 200
    body = response.json()
    assert "<CARD_1:1111>" in body["redacted_text"]
    assert "4111" not in body["redacted_text"]
    assert body["tokens"][0]["type"] == "credit_card"


def test_malaysian_ic_detector_with_and_without_dashes() -> None:
    client = make_client()

    response = client.post("/redact", json={"text": "IC 900101-14-5678 and 900101145678"})

    assert response.status_code == 200
    body = response.json()
    assert "<MYIC_1>" in body["redacted_text"]
    assert "<MYIC_2>" in body["redacted_text"]
    assert [token["type"] for token in body["tokens"]] == ["malaysian_ic", "malaysian_ic"]


def test_metrics_cover_redactions_and_reveal_success_failure() -> None:
    client = make_client()
    redacted = client.post("/redact", json={"text": "Email ali@example.com and call +60 12-345 6789"}).json()

    success = client.post(
        "/reveal",
        json={
            "audit_id": redacted["audit_id"],
            "text_with_placeholders": redacted["redacted_text"],
        },
    )
    failure = client.post(
        "/reveal",
        json={
            "audit_id": redacted["audit_id"],
            "text_with_placeholders": "<EMAIL_2>",
        },
    )
    metrics = client.get("/metrics")

    assert success.status_code == 200
    assert failure.status_code == 400
    assert metrics.json()["redactions_by_type"] == {"email": 1, "phone": 1}
    assert metrics.json()["reveal_success"] == 1
    assert metrics.json()["reveal_failure"] == 1
    assert metrics.json()["average_tokens_redacted_per_request"] == 2


def test_unknown_policy_is_rejected() -> None:
    client = make_client()

    response = client.post("/redact", json={"text": "hello", "policies": ["strict"]})

    assert response.status_code == 400
    assert "unknown policies" in response.json()["detail"]


def test_redact_empty_text() -> None:
    client = make_client()

    response = client.post("/redact", json={"text": ""})

    assert response.status_code == 200
    body = response.json()
    assert body["redacted_text"] == ""
    assert body["tokens"] == []


def test_redact_code_fence_only() -> None:
    client = make_client()

    response = client.post("/redact", json={"text": "```\nemail dev@example.com\n```"})

    assert response.status_code == 200
    body = response.json()
    assert body["redacted_text"] == "```\nemail dev@example.com\n```"
    assert body["tokens"] == []


def test_redact_all_pii_text() -> None:
    client = make_client()

    response = client.post("/redact", json={"text": "+60 12-345 6789"})

    assert response.status_code == 200
    body = response.json()
    assert body["redacted_text"] == "<PHONE_1>"
    assert body["tokens"] == [{"placeholder": "<PHONE_1>", "type": "phone"}]


def test_policies_default_accepted() -> None:
    client = make_client()

    response = client.post("/redact", json={"text": "hello", "policies": ["default"]})

    assert response.status_code == 200
    assert response.json()["redacted_text"] == "hello"
