
from dataclasses import replace

from security_escalation.models import (
    Decision,
    EscalationStatus,
    HumanDecision,
)
from security_escalation.engine import EscalationEngine, EscalationError
from security_escalation.case_store import CaseStore


class ApprovalError(Exception):
    """Raised when human approval is invalid."""


class ApprovalService:
    def __init__(
        self,
        escalation_engine: EscalationEngine,
        case_store: CaseStore,
        clock,
    ):
        self.engine = escalation_engine
        self.case_store = case_store
        self.clock = clock
        self.decisions = {}
        self.additional_information = {}

    def acknowledge(
        self,
        escalation_id: str,
        reviewer_id: str,
        reviewer_role: str,
        decision: Decision,
        reason: str,
    ):
        if not isinstance(reviewer_id, str) or not reviewer_id.strip():
            raise ApprovalError("Reviewer ID is required")

        if not isinstance(reviewer_role, str) or not reviewer_role.strip():
            raise ApprovalError("Reviewer role is required")

        if not isinstance(decision, Decision):
            raise ApprovalError("Invalid human decision")

        if not isinstance(reason, str) or not reason.strip():
            raise ApprovalError("Decision reason is required")

        if not isinstance(escalation_id, str) or not escalation_id.strip():
            raise ApprovalError("Escalation ID is required")

        try:
            result = self.engine.get_result(escalation_id)
        except EscalationError as exc:
            raise ApprovalError(str(exc)) from exc

        if reviewer_role != result.assigned_role:
            raise ApprovalError(
                "Reviewer is not authorized for this escalation"
            )

        if escalation_id in self.decisions:
            raise ApprovalError("Escalation already has a human decision")

        if result.status != EscalationStatus.AWAITING_ACKNOWLEDGMENT:
            raise ApprovalError("Escalation is not awaiting acknowledgment")

        now = self.clock()

        if now.tzinfo is None or now.utcoffset() is None:
            raise ApprovalError(
                "Clock must return timezone-aware datetime"
            )

        if now >= result.acknowledgment_deadline:
            raise ApprovalError("Acknowledgment deadline has expired")

        human_decision = HumanDecision(
            escalation_id=escalation_id,
            reviewer_id=reviewer_id,
            reviewer_role=reviewer_role,
            decision=decision,
            reason=reason,
            decided_at=now,
        )

        if decision == Decision.APPROVE:
            new_status = EscalationStatus.ACKNOWLEDGED
        elif decision == Decision.REJECT:
            new_status = EscalationStatus.REJECTED
        else:
            new_status = EscalationStatus.MORE_INFO_REQUIRED

        updated_result = replace(result, status=new_status)

        self.engine.update_result(escalation_id, updated_result)
        self.decisions[escalation_id] = human_decision

        return human_decision

    def provide_additional_information(
        self,
        escalation_id: str,
        requester_id: str,
        information: str,
    ):
        if not isinstance(escalation_id, str) or not escalation_id.strip():
            raise ApprovalError("Escalation ID is required")

        if not isinstance(requester_id, str) or not requester_id.strip():
            raise ApprovalError("Requester ID is required")

        if not isinstance(information, str) or not information.strip():
            raise ApprovalError("Additional information is required")

        try:
            result = self.engine.get_result(escalation_id)
        except EscalationError as exc:
            raise ApprovalError(str(exc)) from exc

        if result.status != EscalationStatus.MORE_INFO_REQUIRED:
            raise ApprovalError(
                "Escalation is not waiting for additional information"
            )

        updated_result = replace(
            result,
            status=EscalationStatus.AWAITING_ACKNOWLEDGMENT,
        )

        self.engine.update_result(escalation_id, updated_result)

        self.additional_information[escalation_id] = {
            "requester_id": requester_id,
            "information": information,
        }

        self.decisions.pop(escalation_id, None)

        return updated_result

    def get_decision(self, escalation_id: str):
        decision = self.decisions.get(escalation_id)

        if decision is None:
            raise ApprovalError("No human decision exists")

        return decision
