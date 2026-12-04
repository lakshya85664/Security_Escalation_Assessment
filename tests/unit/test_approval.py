import pytest
from datetime import datetime, timedelta, timezone

from security_escalation.models import (
    EscalationRequest,
    Severity,
    Decision,
    EscalationStatus,
)
from security_escalation.routing import RoutingEngine
from security_escalation.case_store import CaseStore
from security_escalation.engine import EscalationEngine
from security_escalation.approval import ApprovalService, ApprovalError


class FakeClock:
    def __init__(self):
        self.current = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)

    def now(self):
        return self.current

    def advance(self, seconds):
        self.current += timedelta(seconds=seconds)


@pytest.fixture
def approval_setup():
    clock = FakeClock()
    routing = RoutingEngine("policies/escalation_routes.yaml")
    store = CaseStore()
    engine = EscalationEngine(routing, store, clock.now)
    approval = ApprovalService(engine, store, clock.now)

    request = EscalationRequest(
        case_id="APPROVAL-001",
        severity=Severity.CRITICAL,
        summary="Suspicious account takeover.",
        requester_id="agent-001",
        idempotency_key="APPROVAL-KEY-001",
    )

    result = engine.escalate(request)

    return clock, engine, approval, result


def test_authorized_reviewer_can_approve(approval_setup):
    _, _, approval, result = approval_setup

    decision = approval.acknowledge(
        result.escalation_id,
        "reviewer-001",
        "security_supervisor",
        Decision.APPROVE,
        "Incident reviewed and approved.",
    )

    assert decision.decision == Decision.APPROVE


def test_approval_updates_escalation_status(approval_setup):
    _, engine, approval, result = approval_setup

    approval.acknowledge(
        result.escalation_id,
        "reviewer-001",
        "security_supervisor",
        Decision.APPROVE,
        "Approved after review.",
    )

    updated = engine.get_result(result.escalation_id)

    assert updated.status == EscalationStatus.ACKNOWLEDGED


def test_reject_decision_updates_status(approval_setup):
    _, engine, approval, result = approval_setup

    approval.acknowledge(
        result.escalation_id,
        "reviewer-001",
        "security_supervisor",
        Decision.REJECT,
        "Incident report rejected.",
    )

    updated = engine.get_result(result.escalation_id)

    assert updated.status == EscalationStatus.REJECTED


def test_unauthorized_reviewer_is_rejected(approval_setup):
    _, _, approval, result = approval_setup

    with pytest.raises(ApprovalError, match="not authorized"):
        approval.acknowledge(
            result.escalation_id,
            "reviewer-002",
            "support_supervisor",
            Decision.APPROVE,
            "Attempted unauthorized approval.",
        )


def test_reviewer_id_is_required(approval_setup):
    _, _, approval, result = approval_setup

    with pytest.raises(ApprovalError, match="Reviewer ID"):
        approval.acknowledge(
            result.escalation_id,
            "",
            "security_supervisor",
            Decision.APPROVE,
            "Test reason.",
        )


def test_reviewer_role_is_required(approval_setup):
    _, _, approval, result = approval_setup

    with pytest.raises(ApprovalError, match="Reviewer role"):
        approval.acknowledge(
            result.escalation_id,
            "reviewer-001",
            "",
            Decision.APPROVE,
            "Test reason.",
        )


def test_decision_reason_is_required(approval_setup):
    _, _, approval, result = approval_setup

    with pytest.raises(ApprovalError, match="reason"):
        approval.acknowledge(
            result.escalation_id,
            "reviewer-001",
            "security_supervisor",
            Decision.APPROVE,
            "",
        )


def test_invalid_decision_is_rejected(approval_setup):
    _, _, approval, result = approval_setup

    with pytest.raises(ApprovalError, match="Invalid human decision"):
        approval.acknowledge(
            result.escalation_id,
            "reviewer-001",
            "security_supervisor",
            "approve",
            "Test reason.",
        )


def test_expired_acknowledgment_is_rejected(approval_setup):
    clock, _, approval, result = approval_setup

    clock.advance(121)

    with pytest.raises(ApprovalError, match="deadline has expired"):
        approval.acknowledge(
            result.escalation_id,
            "reviewer-001",
            "security_supervisor",
            Decision.APPROVE,
            "Late approval.",
        )


def test_duplicate_human_decision_is_rejected(approval_setup):
    _, _, approval, result = approval_setup

    approval.acknowledge(
        result.escalation_id,
        "reviewer-001",
        "security_supervisor",
        Decision.APPROVE,
        "First approval.",
    )

    with pytest.raises(ApprovalError, match="already has a human decision"):
        approval.acknowledge(
            result.escalation_id,
            "reviewer-001",
            "security_supervisor",
            Decision.APPROVE,
            "Duplicate approval.",
        )


def test_decision_can_be_retrieved(approval_setup):
    _, _, approval, result = approval_setup

    approval.acknowledge(
        result.escalation_id,
        "reviewer-001",
        "security_supervisor",
        Decision.APPROVE,
        "Reviewed.",
    )

    saved = approval.get_decision(result.escalation_id)

    assert saved.reviewer_id == "reviewer-001"
    assert saved.reason == "Reviewed."


def test_missing_escalation_is_rejected(approval_setup):
    _, _, approval, _ = approval_setup

    with pytest.raises(ApprovalError, match="does not exist"):
        approval.acknowledge(
            "UNKNOWN-ESC",
            "reviewer-001",
            "security_supervisor",
            Decision.APPROVE,
            "Test.",
        )

@pytest.mark.parametrize(
    "field,value",
    [
        ("reviewer_id", None),
        ("reviewer_role", None),
        ("reason", None),
        ("escalation_id", None),
    ],
)
def test_approval_rejects_invalid_input_types(
    approval_setup, field, value
):
    _, _, approval, result = approval_setup

    arguments = {
        "escalation_id": result.escalation_id,
        "reviewer_id": "reviewer-001",
        "reviewer_role": "security_supervisor",
        "decision": Decision.APPROVE,
        "reason": "Reviewed.",
    }
    arguments[field] = value

    with pytest.raises(ApprovalError):
        approval.acknowledge(**arguments)


def test_request_more_info_workflow(approval_setup):
    _, engine, approval, result = approval_setup

    approval.acknowledge(
        result.escalation_id,
        "reviewer-001",
        "security_supervisor",
        Decision.REQUEST_MORE_INFO,
        "Additional evidence required.",
    )

    assert engine.get_result(
        result.escalation_id
    ).status == EscalationStatus.MORE_INFO_REQUIRED

    approval.provide_additional_information(
        result.escalation_id,
        "agent-001",
        "Additional account activity evidence attached.",
    )

    assert engine.get_result(
        result.escalation_id
    ).status == EscalationStatus.AWAITING_ACKNOWLEDGMENT

    approval.acknowledge(
        result.escalation_id,
        "reviewer-001",
        "security_supervisor",
        Decision.APPROVE,
        "Additional evidence reviewed.",
    )

    assert engine.get_result(
        result.escalation_id
    ).status == EscalationStatus.ACKNOWLEDGED