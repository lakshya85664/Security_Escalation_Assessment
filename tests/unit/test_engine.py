
import pytest
from datetime import datetime, timezone

from security_escalation.models import (
    EscalationRequest,
    Severity,
    EscalationStatus,
)
from security_escalation.routing import RoutingEngine
from security_escalation.case_store import CaseStore
from security_escalation.engine import (
    EscalationEngine,
    EscalationError,
    DuplicateEscalationError,
)


@pytest.fixture
def engine_setup():
    clock = lambda: datetime(
        2026, 12, 4, 10, 0, tzinfo=timezone.utc
    )

    routing = RoutingEngine("policies/escalation_routes.yaml")
    store = CaseStore()
    engine = EscalationEngine(routing, store, clock)

    return store, engine


def make_request(**overrides):
    values = {
        "case_id": "ENGINE-001",
        "severity": Severity.HIGH,
        "summary": "Possible account takeover.",
        "requester_id": "agent-001",
        "idempotency_key": "ENGINE-KEY-001",
    }
    values.update(overrides)
    return EscalationRequest(**values)


def test_engine_rejects_invalid_request_object(engine_setup):
    _, engine = engine_setup

    with pytest.raises(EscalationError, match="Invalid escalation request"):
        engine.escalate(None)


@pytest.mark.parametrize(
    "field",
    ["case_id", "requester_id", "summary", "idempotency_key"],
)
def test_engine_rejects_empty_required_fields(engine_setup, field):
    _, engine = engine_setup

    request = make_request(**{field: "   "})

    with pytest.raises(EscalationError, match="required"):
        engine.escalate(request)


def test_engine_rejects_invalid_severity(engine_setup):
    _, engine = engine_setup

    request = make_request(severity="critical")

    with pytest.raises(EscalationError, match="Invalid severity"):
        engine.escalate(request)


def test_engine_rejects_naive_clock(engine_setup):
    _, engine = engine_setup
    engine.clock = lambda: datetime(2026, 12, 4, 10, 0)

    with pytest.raises(EscalationError, match="timezone-aware"):
        engine.escalate(make_request())


def test_engine_creates_escalation_and_pauses_automation(engine_setup):
    store, engine = engine_setup

    result = engine.escalate(make_request())

    assert result.status == EscalationStatus.AWAITING_ACKNOWLEDGMENT
    assert result.automation_paused is True
    assert result.queue == "security_incident_queue"
    assert result.assigned_role == "security_lead"

    case = store.get("ENGINE-001")
    assert case.automation_paused is True
    assert case.escalation_id == result.escalation_id


def test_engine_rejects_duplicate_case_id_with_new_key(engine_setup):
    store, engine = engine_setup

    engine.escalate(make_request())

    duplicate = make_request(
        idempotency_key="ENGINE-KEY-002"
    )

    with pytest.raises(EscalationError, match="Case already exists"):
        engine.escalate(duplicate)

    assert store.count() == 1


def test_engine_rejects_idempotency_key_reuse_with_changed_data(
    engine_setup,
):
    _, engine = engine_setup

    engine.escalate(make_request())

    changed_request = make_request(
        summary="Different security incident summary."
    )

    with pytest.raises(DuplicateEscalationError, match="reused"):
        engine.escalate(changed_request)


def test_engine_returns_existing_result_for_exact_replay(engine_setup):
    store, engine = engine_setup

    request = make_request()

    first = engine.escalate(request)
    second = engine.escalate(request)

    assert first == second
    assert first.escalation_id == second.escalation_id
    assert store.count() == 1
