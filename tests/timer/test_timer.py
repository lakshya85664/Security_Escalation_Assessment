import pytest
from datetime import datetime, timedelta, timezone

from security_escalation.models import (
    EscalationRequest,
    Severity,
    EscalationStatus,
)
from security_escalation.routing import RoutingEngine
from security_escalation.case_store import CaseStore
from security_escalation.engine import EscalationEngine
from security_escalation.timer import AcknowledgmentTimer, TimerError
from security_escalation.approval import ApprovalService
from security_escalation.recovery import RecoveryService
from security_escalation.notifications import NotificationService
from security_escalation.audit import AuditLogger
from security_escalation.workflow import EscalationWorkflow


class FakeClock:
    def __init__(self):
        self.current = datetime(
            2026, 12, 4, 10, 0, tzinfo=timezone.utc
        )

    def now(self):
        return self.current

    def advance(self, seconds):
        self.current += timedelta(seconds=seconds)


@pytest.fixture
def setup():
    clock = FakeClock()
    routing = RoutingEngine("policies/escalation_routes.yaml")
    store = CaseStore()
    engine = EscalationEngine(routing, store, clock.now)
    timer = AcknowledgmentTimer(engine, clock.now)

    request = EscalationRequest(
        case_id="TIMER-001",
        severity=Severity.CRITICAL,
        summary="Possible account takeover.",
        requester_id="agent-001",
        idempotency_key="TIMER-KEY-001",
    )

    result = engine.escalate(request)

    return clock, engine, timer, result


def test_before_deadline_remains_pending(setup):
    _, engine, timer, result = setup

    updated = timer.check_timeout(result.escalation_id)

    assert updated.status == EscalationStatus.AWAITING_ACKNOWLEDGMENT
    assert engine.get_result(result.escalation_id) == updated


def test_deadline_triggers_re_escalation(setup):
    clock, _, timer, result = setup
    clock.advance(121)

    updated = timer.check_timeout(result.escalation_id)

    assert updated.status == EscalationStatus.RE_ESCALATED


def test_exact_deadline_triggers_re_escalation(setup):
    clock, _, timer, result = setup

    seconds = int(
        (result.acknowledgment_deadline - clock.now()).total_seconds()
    )
    clock.advance(seconds)

    updated = timer.check_timeout(result.escalation_id)

    assert updated.status == EscalationStatus.RE_ESCALATED


def test_secondary_queue_is_assigned(setup):
    clock, _, timer, result = setup
    clock.advance(121)

    updated = timer.check_timeout(result.escalation_id)

    assert updated.queue == "security_incident_queue"
    assert updated.assigned_role == "security_lead"


def test_repeated_timeout_does_not_change_result(setup):
    clock, _, timer, result = setup
    clock.advance(121)

    first = timer.check_timeout(result.escalation_id)
    second = timer.check_timeout(result.escalation_id)

    assert first == second


def test_missing_escalation_raises_error(setup):
    _, _, timer, _ = setup

    with pytest.raises(Exception, match="does not exist"):
        timer.check_timeout("UNKNOWN-ESC")


def test_naive_datetime_clock_is_rejected(setup):
    _, engine, _, result = setup

    timer = AcknowledgmentTimer(
        engine,
        lambda: datetime(2026, 12, 4, 10, 0),
    )

    with pytest.raises(TimerError, match="timezone-aware"):
        timer.check_timeout(result.escalation_id)


def test_check_all_timeouts(setup):
    clock, engine, timer, first = setup

    second = engine.escalate(
        EscalationRequest(
            case_id="TIMER-002",
            severity=Severity.HIGH,
            summary="Suspicious account behavior.",
            requester_id="agent-002",
            idempotency_key="TIMER-KEY-002",
        )
    )

    clock.advance(301)

    results = timer.check_all_timeouts()

    assert len(results) == 2
    assert engine.get_result(first.escalation_id).status == (
        EscalationStatus.RE_ESCALATED
    )
    assert engine.get_result(second.escalation_id).status == (
        EscalationStatus.RE_ESCALATED
    )


def test_workflow_sends_secondary_notification_once(tmp_path):
    clock = FakeClock()
    routing = RoutingEngine("policies/escalation_routes.yaml")
    store = CaseStore()
    engine = EscalationEngine(routing, store, clock.now)

    approval = ApprovalService(engine, store, clock.now)
    timer = AcknowledgmentTimer(engine, clock.now)

    recovery = RecoveryService(
        engine,
        store,
        {"security_supervisor"},
        clock.now,
    )

    notifications = NotificationService(clock.now)
    audit = AuditLogger(tmp_path / "audit.jsonl")

    workflow = EscalationWorkflow(
        engine,
        approval,
        timer,
        recovery,
        notifications,
        audit,
    )

    request = EscalationRequest(
        case_id="TIMER-WORKFLOW-001",
        severity=Severity.CRITICAL,
        summary="Possible account takeover.",
        requester_id="agent-001",
        idempotency_key="TIMER-WORKFLOW-KEY-001",
    )

    result = workflow.create_escalation(request)

    clock.advance(121)

    first = workflow.check_timeout(result.escalation_id)
    second = workflow.check_timeout(result.escalation_id)

    sent = notifications.get_notifications(result.escalation_id)

    assert first.status == EscalationStatus.RE_ESCALATED
    assert second.status == EscalationStatus.RE_ESCALATED
    assert len(sent) == 2

    secondary = sent[1]

    assert secondary.recipient_queue == "security_incident_queue"
    assert secondary.recipient_role == "security_lead"

    events = audit.get_events("TIMER-WORKFLOW-001")

    assert len(events) == 2
    assert events[1].event_type == "acknowledgment_timeout"
    assert audit.verify_jsonl()