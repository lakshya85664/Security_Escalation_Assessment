import json
import pytest

from security_escalation.audit import AuditLogger, AuditError


@pytest.fixture
def audit(tmp_path):
    return AuditLogger(tmp_path / "logs" / "audit.jsonl")


def test_record_audit_event(audit):
    event = audit.record(
        "escalation_created",
        "CASE-001",
        "agent-001",
        "success",
    )

    assert event.event_type == "escalation_created"
    assert event.case_id == "CASE-001"
    assert event.outcome == "success"


def test_audit_event_has_unique_id(audit):
    first = audit.record("event_one", "CASE-001", "agent", "success")
    second = audit.record("event_two", "CASE-001", "agent", "success")

    assert first.event_id != second.event_id


def test_audit_event_is_persisted_as_jsonl(audit):
    audit.record(
        "escalation_created",
        "CASE-001",
        "agent-001",
        "success",
    )

    with audit.output_path.open(encoding="utf-8") as file:
        event = json.loads(file.readline())

    assert event["case_id"] == "CASE-001"
    assert event["event_type"] == "escalation_created"


def test_get_all_events(audit):
    audit.record("event_one", "CASE-001", "agent", "success")
    audit.record("event_two", "CASE-002", "agent", "success")

    assert len(audit.get_events()) == 2


def test_filter_events_by_case(audit):
    audit.record("event_one", "CASE-001", "agent", "success")
    audit.record("event_two", "CASE-002", "agent", "success")

    events = audit.get_events("CASE-001")

    assert len(events) == 1
    assert events[0].case_id == "CASE-001"


@pytest.mark.parametrize(
    "event_type,case_id,actor_id,outcome",
    [
        ("", "CASE-001", "agent", "success"),
        ("event", "", "agent", "success"),
        ("event", "CASE-001", "", "success"),
        ("event", "CASE-001", "agent", ""),
    ],
)
def test_reject_empty_required_fields(
    audit,
    event_type,
    case_id,
    actor_id,
    outcome,
):
    with pytest.raises(AuditError, match="cannot be empty"):
        audit.record(event_type, case_id, actor_id, outcome)


def test_verify_valid_jsonl(audit):
    audit.record("event", "CASE-001", "agent", "success")

    assert audit.verify_jsonl() is True


def test_verify_corrupted_jsonl(tmp_path):
    path = tmp_path / "corrupted.jsonl"
    path.write_text("{invalid json}\n", encoding="utf-8")

    audit = AuditLogger(path)

    assert audit.verify_jsonl() is False


def test_empty_audit_file_is_valid(audit):
    assert audit.verify_jsonl() is True


def test_audit_persistence_failure(tmp_path):
    directory = tmp_path / "directory"
    directory.mkdir()

    audit = AuditLogger(directory)

    with pytest.raises(AuditError, match="Could not persist"):
        audit.record("event", "CASE-001", "agent", "success")

    assert audit.get_events() == []