import pytest
from dataclasses import FrozenInstanceError
from datetime import timezone

from security_escalation.models import (
    Severity,
    EscalationStatus,
    CaseState,
    Decision,
    EscalationRequest,
    EscalationResult,
    HumanDecision,
    EscalationCase,
    content_fingerprint,
    utc_now,
)


def test_severity_values():
    assert Severity.LOW.value == "low"
    assert Severity.MEDIUM.value == "medium"
    assert Severity.HIGH.value == "high"
    assert Severity.CRITICAL.value == "critical"


def test_escalation_status_values():
    assert EscalationStatus.AWAITING_ACKNOWLEDGMENT.value == "awaiting_acknowledgment"
    assert EscalationStatus.RE_ESCALATED.value == "re_escalated"
    assert EscalationStatus.RESOLVED.value == "resolved"


def test_case_states():
    assert CaseState.OPEN.value == "open"
    assert CaseState.FROZEN.value == "frozen"
    assert CaseState.ESCALATED.value == "escalated"
    assert CaseState.RESOLVED.value == "resolved"


def test_decision_values():
    assert Decision.APPROVE.value == "approve"
    assert Decision.REJECT.value == "reject"
    assert Decision.REQUEST_MORE_INFO.value == "request_more_info"


def test_utc_now_is_timezone_aware():
    result = utc_now()
    assert result.tzinfo == timezone.utc


def test_escalation_request_creation():
    request = EscalationRequest(
        case_id="CASE-001",
        severity=Severity.HIGH,
        summary="Suspicious login activity",
        requester_id="agent-001",
        idempotency_key="KEY-001",
    )

    assert request.case_id == "CASE-001"
    assert request.severity == Severity.HIGH
    assert request.metadata == {}


def test_escalation_request_is_immutable():
    request = EscalationRequest(
        case_id="CASE-002",
        severity=Severity.LOW,
        summary="Test incident",
        requester_id="agent-001",
        idempotency_key="KEY-002",
    )

    with pytest.raises(FrozenInstanceError):
        request.case_id = "CHANGED"


def test_escalation_result_creation():
    now = utc_now()

    result = EscalationResult(
        case_id="CASE-003",
        queue="security_queue",
        assigned_role="security_lead",
        status=EscalationStatus.AWAITING_ACKNOWLEDGMENT,
        automation_paused=True,
        acknowledgment_deadline=now,
        escalation_id="ESC-001",
        created_at=now,
        policy_version="1.0",
    )

    assert result.automation_paused is True
    assert result.status == EscalationStatus.AWAITING_ACKNOWLEDGMENT


def test_human_decision_creation():
    decision = HumanDecision(
        escalation_id="ESC-001",
        reviewer_id="reviewer-001",
        reviewer_role="security_lead",
        decision=Decision.APPROVE,
        reason="Incident reviewed",
    )

    assert decision.decision == Decision.APPROVE
    assert decision.reason == "Incident reviewed"


def test_escalation_case_creation():
    now = utc_now()

    case = EscalationCase(
        case_id="CASE-004",
        severity=Severity.CRITICAL,
        state=CaseState.ESCALATED,
        automation_paused=True,
        escalation_id="ESC-004",
        created_at=now,
        updated_at=now,
    )

    assert case.state == CaseState.ESCALATED
    assert case.automation_paused is True
    assert case.version == 1


def test_content_fingerprint_is_deterministic():
    first = content_fingerprint({"case_id": "CASE-1", "severity": "high"})
    second = content_fingerprint({"severity": "high", "case_id": "CASE-1"})

    assert first == second


def test_content_fingerprint_changes_with_content():
    first = content_fingerprint({"case_id": "CASE-1"})
    second = content_fingerprint({"case_id": "CASE-2"})

    assert first != second