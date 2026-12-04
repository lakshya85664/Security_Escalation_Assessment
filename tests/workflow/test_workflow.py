import pytest
from datetime import datetime, timedelta, timezone

from security_escalation.models import (
    EscalationRequest,
    Severity,
    Decision,
    CaseState,
    EscalationStatus,
)
from security_escalation.routing import RoutingEngine
from security_escalation.case_store import CaseStore
from security_escalation.engine import (
    EscalationEngine,
    DuplicateEscalationError,
)
from security_escalation.approval import ApprovalService
from security_escalation.timer import AcknowledgmentTimer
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
def workflow_setup(tmp_path):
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
    audit = AuditLogger(tmp_path / "workflow_audit.jsonl")

    workflow = EscalationWorkflow(
        engine,
        approval,
        timer,
        recovery,
        notifications,
        audit,
    )

    return clock, store, engine, workflow, notifications, audit


def make_request(
    case_id="WORKFLOW-001",
    key="WORKFLOW-KEY-001",
):
    return EscalationRequest(
        case_id=case_id,
        severity=Severity.CRITICAL,
        summary="Possible account takeover detected.",
        requester_id="security_agent_001",
        idempotency_key=key,
    )


def test_complete_escalation_lifecycle(workflow_setup):
    _, store, engine, workflow, notifications, audit = workflow_setup

    result = workflow.create_escalation(make_request())

    assert result.status == EscalationStatus.AWAITING_ACKNOWLEDGMENT
    assert result.automation_paused is True
    assert store.count() == 1
    assert len(notifications.get_notifications()) == 1

    decision = workflow.acknowledge(
        result.escalation_id,
        "reviewer_001",
        "security_supervisor",
        Decision.APPROVE,
        "Incident reviewed.",
    )

    assert decision.decision == Decision.APPROVE
    assert engine.get_result(result.escalation_id).status == (
        EscalationStatus.ACKNOWLEDGED
    )

    recovered = workflow.recover(
        result.escalation_id,
        "reviewer_001",
        "security_supervisor",
        Decision.APPROVE,
        "Recovery approved after security checks.",
    )

    assert recovered.state == CaseState.RESOLVED
    assert recovered.automation_paused is False

    events = audit.get_events("WORKFLOW-001")

    assert len(events) == 3
    assert audit.verify_jsonl()


def test_workflow_replay_does_not_duplicate_notifications(workflow_setup):
    _, store, _, workflow, notifications, audit = workflow_setup

    request = make_request()

    first = workflow.create_escalation(request)
    second = workflow.create_escalation(request)

    assert first.escalation_id == second.escalation_id
    assert store.count() == 1
    assert len(notifications.get_notifications()) == 1
    assert len(audit.get_events()) == 1


def test_reused_key_with_different_content_is_rejected(workflow_setup):
    _, store, _, workflow, notifications, audit = workflow_setup

    workflow.create_escalation(make_request())

    modified = EscalationRequest(
        case_id="WORKFLOW-002",
        severity=Severity.HIGH,
        summary="Different incident.",
        requester_id="security_agent_001",
        idempotency_key="WORKFLOW-KEY-001",
    )

    with pytest.raises(DuplicateEscalationError):
        workflow.create_escalation(modified)

    assert store.count() == 1
    assert len(notifications.get_notifications()) == 1
    assert len(audit.get_events()) == 1


def test_workflow_timeout_routes_to_secondary_reviewer(workflow_setup):
    clock, _, _, workflow, notifications, audit = workflow_setup

    result = workflow.create_escalation(make_request())

    clock.advance(121)

    updated = workflow.check_timeout(result.escalation_id)

    assert updated.status == EscalationStatus.RE_ESCALATED
    assert updated.queue == "security_incident_queue"
    assert updated.assigned_role == "security_lead"

    sent = notifications.get_notifications(result.escalation_id)

    assert len(sent) == 2
    assert sent[1].recipient_role == "security_lead"
    assert len(audit.get_events()) == 2


def test_repeated_workflow_timeout_is_idempotent(workflow_setup):
    clock, _, _, workflow, notifications, audit = workflow_setup

    result = workflow.create_escalation(make_request())

    clock.advance(121)

    workflow.check_timeout(result.escalation_id)
    workflow.check_timeout(result.escalation_id)

    assert len(notifications.get_notifications()) == 2
    assert len(audit.get_events()) == 2


def test_workflow_rejects_unauthorized_reviewer(workflow_setup):
    _, _, _, workflow, _, audit = workflow_setup

    result = workflow.create_escalation(make_request())

    with pytest.raises(Exception, match="not authorized"):
        workflow.acknowledge(
            result.escalation_id,
            "reviewer_002",
            "support_supervisor",
            Decision.APPROVE,
            "Unauthorized attempt.",
        )

    assert len(audit.get_events()) == 1


def test_workflow_rejects_recovery_without_approval(workflow_setup):
    _, _, _, workflow, _, _ = workflow_setup

    result = workflow.create_escalation(make_request())

    with pytest.raises(Exception, match="acknowledged"):
        workflow.recover(
            result.escalation_id,
            "reviewer_001",
            "security_supervisor",
            Decision.APPROVE,
            "Attempted recovery without review.",
        )


def test_workflow_audit_contains_recovery_event(workflow_setup):
    _, _, _, workflow, _, audit = workflow_setup

    result = workflow.create_escalation(make_request())

    workflow.acknowledge(
        result.escalation_id,
        "reviewer_001",
        "security_supervisor",
        Decision.APPROVE,
        "Incident reviewed.",
    )

    workflow.recover(
        result.escalation_id,
        "reviewer_001",
        "security_supervisor",
        Decision.APPROVE,
        "Recovery approved.",
    )

    events = audit.get_events("WORKFLOW-001")

    assert [event.event_type for event in events] == [
        "escalation_created",
        "human_decision_recorded",
        "automation_recovered",
    ]