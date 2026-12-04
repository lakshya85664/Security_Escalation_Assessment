import json

from security_escalation.audit import AuditLogger


def test_customer_identifiers_are_redacted(tmp_path):
    audit = AuditLogger(tmp_path / "privacy.jsonl")

    event = audit.record(
        "security_review",
        "CASE-PRIVACY-001",
        "security_agent",
        "success",
        {
            "customer_id": "CUSTOMER-12345",
            "account_number": "123456789",
            "summary": "Suspicious login detected.",
        },
    )

    assert event.details["customer_id"] == "[REDACTED]"
    assert event.details["account_number"] == "[REDACTED]"
    assert event.details["summary"] == "Suspicious login detected."


def test_credentials_are_redacted(tmp_path):
    audit = AuditLogger(tmp_path / "credentials.jsonl")

    event = audit.record(
        "authentication_review",
        "CASE-PRIVACY-002",
        "security_agent",
        "success",
        {
            "password": "SuperSecretPassword",
            "api_key": "sample-api-key",
            "access_token": "sample-access-token",
            "secret": "private-secret",
        },
    )

    assert event.details["password"] == "[REDACTED]"
    assert event.details["api_key"] == "[REDACTED]"
    assert event.details["access_token"] == "[REDACTED]"
    assert event.details["secret"] == "[REDACTED]"


def test_nested_sensitive_values_are_redacted(tmp_path):
    audit = AuditLogger(tmp_path / "nested.jsonl")

    event = audit.record(
        "security_review",
        "CASE-PRIVACY-003",
        "security_agent",
        "success",
        {
            "review": {
                "customer_id": "CUSTOMER-999",
                "metadata": {
                    "email": "customer@example.com",
                    "result": "suspicious",
                },
            }
        },
    )

    assert event.details["review"]["customer_id"] == "[REDACTED]"
    assert event.details["review"]["metadata"]["email"] == "[REDACTED]"
    assert event.details["review"]["metadata"]["result"] == "suspicious"


def test_sensitive_values_inside_lists_are_redacted(tmp_path):
    audit = AuditLogger(tmp_path / "list.jsonl")

    event = audit.record(
        "security_review",
        "CASE-PRIVACY-004",
        "security_agent",
        "success",
        {
            "records": [
                {"customer_id": "CUSTOMER-111"},
                {"password": "secret-password"},
                {"status": "reviewed"},
            ]
        },
    )

    records = event.details["records"]

    assert records[0]["customer_id"] == "[REDACTED]"
    assert records[1]["password"] == "[REDACTED]"
    assert records[2]["status"] == "reviewed"


def test_sensitive_values_are_not_persisted(tmp_path):
    path = tmp_path / "persisted_privacy.jsonl"
    audit = AuditLogger(path)

    audit.record(
        "security_review",
        "CASE-PRIVACY-005",
        "security_agent",
        "success",
        {
            "customer_id": "PRIVATE-CUSTOMER-123",
            "password": "PRIVATE-PASSWORD-123",
            "api_token": "PRIVATE-TOKEN-123",
        },
    )

    persisted = path.read_text(encoding="utf-8")

    assert "PRIVATE-CUSTOMER-123" not in persisted
    assert "PRIVATE-PASSWORD-123" not in persisted
    assert "PRIVATE-TOKEN-123" not in persisted
    assert persisted.count("[REDACTED]") == 3


def test_non_sensitive_audit_details_are_preserved(tmp_path):
    audit = AuditLogger(tmp_path / "normal.jsonl")

    event = audit.record(
        "escalation_created",
        "CASE-PRIVACY-006",
        "security_agent",
        "success",
        {
            "severity": "critical",
            "queue": "security_on_call_queue",
            "automation_paused": True,
        },
    )

    assert event.details["severity"] == "critical"
    assert event.details["queue"] == "security_on_call_queue"
    assert event.details["automation_paused"] is True


def test_persisted_jsonl_contains_redacted_values(tmp_path):
    path = tmp_path / "verified.jsonl"
    audit = AuditLogger(path)

    audit.record(
        "security_review",
        "CASE-PRIVACY-007",
        "security_agent",
        "success",
        {"phone_number": "9876543210"},
    )

    with path.open(encoding="utf-8") as file:
        stored = json.loads(file.readline())

    assert stored["details"]["phone_number"] == "[REDACTED]"
    assert audit.verify_jsonl() is True