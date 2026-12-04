
import pytest
from datetime import datetime, timezone

from security_escalation.models import (
    EscalationRequest,
    Severity,
    Decision,
    CaseState,
)
from security_escalation.routing import RoutingEngine
from security_escalation.case_store import CaseStore
from security_escalation.engine import EscalationEngine
from security_escalation.approval import ApprovalService
from security_escalation.recovery import RecoveryService, RecoveryError


@pytest.fixture
def recovery_setup():
    clock = lambda: datetime(
        2026, 12, 4, 10, 0, tzinfo=timezone.utc
    )

    routing = RoutingEngine("policies/escalation_routes.yaml")
    store = CaseStore()
    engine = EscalationEngine(routing, store, clock)
    approval = ApprovalService(engine, store, clock)

    recovery = RecoveryService(
        engine,
        store,
        {"security_supervisor"},
        clock,
    )

    request = EscalationRequest(
        case_id="RECOVERY-001",
        severity=Severity.CRITICAL,
        summary="Possible account takeover.",
        requester_id="agent-001",
        idempotency_key="RECOVERY-KEY-001",
    )

    result = engine.escalate(request)

    return store, engine, approval, recovery, result


def approve_escalation(approval, result):
    return approval.acknowledge(
        result.escalation_id,
        "reviewer-001",
        "security_supervisor",
        Decision.APPROVE,
        "Incident reviewed.",
    )


def test_recovery_requires_human_approval(recovery_setup):
    _, _, _, recovery, result = recovery_setup

    with pytest.raises(RecoveryError, match="acknowledged"):
        recovery.resume_automation(
            result.escalation_id,
            "reviewer-001",
            "security_supervisor",
            Decision.APPROVE,
            "Recovery requested.",
        )


def test_successful_recovery_resumes_automation(recovery_setup):
    store, _, approval, recovery, result = recovery_setup

    approve_escalation(approval, result)

    recovered = recovery.resume_automation(
        result.escalation_id,
        "reviewer-001",
        "security_supervisor",
        Decision.APPROVE,
        "Security checks completed.",
    )

    assert recovered.state == CaseState.RESOLVED
    assert recovered.automation_paused is False
    assert recovered.version == 2
    assert store.get(result.case_id) == recovered


def test_unauthorized_recovery_is_rejected(recovery_setup):
    _, _, approval, recovery, result = recovery_setup

    approve_escalation(approval, result)

    with pytest.raises(RecoveryError, match="not authorized"):
        recovery.resume_automation(
            result.escalation_id,
            "reviewer-002",
            "support_supervisor",
            Decision.APPROVE,
            "Unauthorized recovery.",
        )


def test_recovery_requires_explicit_approval(recovery_setup):
    _, _, approval, recovery, result = recovery_setup

    approve_escalation(approval, result)

    with pytest.raises(RecoveryError, match="explicit approval"):
        recovery.resume_automation(
            result.escalation_id,
            "reviewer-001",
            "security_supervisor",
            Decision.REJECT,
            "Recovery rejected.",
        )


def test_recovery_requires_reason(recovery_setup):
    _, _, approval, recovery, result = recovery_setup

    approve_escalation(approval, result)

    with pytest.raises(RecoveryError, match="reason"):
        recovery.resume_automation(
            result.escalation_id,
            "reviewer-001",
            "security_supervisor",
            Decision.APPROVE,
            "",
        )


def test_recovery_requires_reviewer_id(recovery_setup):
    _, _, approval, recovery, result = recovery_setup

    approve_escalation(approval, result)

    with pytest.raises(RecoveryError, match="Reviewer ID"):
        recovery.resume_automation(
            result.escalation_id,
            "",
            "security_supervisor",
            Decision.APPROVE,
            "Recovery reason.",
        )


def test_recovery_cannot_be_repeated(recovery_setup):
    _, _, approval, recovery, result = recovery_setup

    approve_escalation(approval, result)

    recovery.resume_automation(
        result.escalation_id,
        "reviewer-001",
        "security_supervisor",
        Decision.APPROVE,
        "Recovery approved.",
    )

    with pytest.raises(RecoveryError, match="already active"):
        recovery.resume_automation(
            result.escalation_id,
            "reviewer-001",
            "security_supervisor",
            Decision.APPROVE,
            "Repeated recovery.",
        )


def test_recovery_rejects_unknown_escalation(recovery_setup):
    _, _, _, recovery, _ = recovery_setup

    with pytest.raises(RecoveryError, match="does not exist"):
        recovery.resume_automation(
            "UNKNOWN-ESC",
            "reviewer-001",
            "security_supervisor",
            Decision.APPROVE,
            "Recovery reason.",
        )


@pytest.mark.parametrize(
    "field,value,error_message",
    [
        ("reviewer_id", None, "Reviewer ID"),
        ("reviewer_role", None, "Reviewer role"),
        ("reason", None, "Recovery reason"),
        ("decision", "approve", "Invalid recovery decision"),
        ("escalation_id", None, "Escalation ID"),
    ],
)
def test_recovery_rejects_invalid_input_types(
    recovery_setup, field, value, error_message
):
    _, _, approval, recovery, result = recovery_setup

    approve_escalation(approval, result)

    arguments = {
        "escalation_id": result.escalation_id,
        "reviewer_id": "reviewer-001",
        "reviewer_role": "security_supervisor",
        "decision": Decision.APPROVE,
        "reason": "Recovery approved.",
    }

    arguments[field] = value

    with pytest.raises(RecoveryError, match=error_message):
        recovery.resume_automation(**arguments)


def test_recovery_rejects_naive_clock(recovery_setup):
    _, _, approval, recovery, result = recovery_setup

    approve_escalation(approval, result)

    recovery.clock = lambda: datetime(2026, 12, 4, 10, 0)

    with pytest.raises(RecoveryError, match="timezone-aware"):
        recovery.resume_automation(
            result.escalation_id,
            "reviewer-001",
            "security_supervisor",
            Decision.APPROVE,
            "Recovery approved.",
        )
