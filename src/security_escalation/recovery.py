
from dataclasses import replace

from security_escalation.models import (
    CaseState,
    Decision,
    EscalationStatus,
)
from security_escalation.engine import EscalationEngine, EscalationError
from security_escalation.case_store import CaseStore


class RecoveryError(Exception):
    """Raised when recovery is not authorized."""


class RecoveryService:
    def __init__(
        self,
        escalation_engine: EscalationEngine,
        case_store: CaseStore,
        authorized_recovery_roles: set[str],
        clock,
    ):
        self.engine = escalation_engine
        self.case_store = case_store
        self.authorized_roles = set(authorized_recovery_roles)
        self.clock = clock

    def resume_automation(
        self,
        escalation_id: str,
        reviewer_id: str,
        reviewer_role: str,
        decision: Decision,
        reason: str,
    ):
        if not isinstance(reviewer_id, str) or not reviewer_id.strip():
            raise RecoveryError("Reviewer ID is required")

        if not isinstance(reviewer_role, str) or not reviewer_role.strip():
            raise RecoveryError("Reviewer role is required")

        if reviewer_role not in self.authorized_roles:
            raise RecoveryError("Reviewer is not authorized for recovery")

        if not isinstance(decision, Decision):
            raise RecoveryError("Invalid recovery decision")

        if decision != Decision.APPROVE:
            raise RecoveryError("Recovery requires explicit approval")

        if not isinstance(reason, str) or not reason.strip():
            raise RecoveryError("Recovery reason is required")

        if not isinstance(escalation_id, str) or not escalation_id.strip():
            raise RecoveryError("Escalation ID is required")

        try:
            result = self.engine.get_result(escalation_id)
        except EscalationError as exc:
            raise RecoveryError(str(exc)) from exc

        if result.status != EscalationStatus.ACKNOWLEDGED:
            raise RecoveryError(
                "Escalation must be acknowledged before recovery"
            )

        case = self.case_store.get(result.case_id)

        if not case.automation_paused:
            raise RecoveryError("Automation is already active")

        now = self.clock()

        if now.tzinfo is None or now.utcoffset() is None:
            raise RecoveryError(
                "Clock must return timezone-aware datetime"
            )

        updated_case = replace(
            case,
            state=CaseState.RESOLVED,
            automation_paused=False,
            updated_at=now,
            version=case.version + 1,
        )

        self.case_store.update_case(updated_case)

        return updated_case
