from security_escalation.models import (
    EscalationRequest,
    Decision,
    EscalationStatus,
)
from security_escalation.engine import EscalationEngine
from security_escalation.approval import ApprovalService
from security_escalation.timer import AcknowledgmentTimer
from security_escalation.recovery import RecoveryService
from security_escalation.notifications import NotificationService
from security_escalation.audit import AuditLogger


class WorkflowError(Exception):
    """Raised when workflow orchestration fails."""


class EscalationWorkflow:
    def __init__(
        self,
        engine: EscalationEngine,
        approval_service: ApprovalService,
        timer: AcknowledgmentTimer,
        recovery_service: RecoveryService,
        notification_service: NotificationService,
        audit_logger: AuditLogger,
    ):
        self.engine = engine
        self.approval_service = approval_service
        self.timer = timer
        self.recovery_service = recovery_service
        self.notification_service = notification_service
        self.audit_logger = audit_logger

    def create_escalation(self, request: EscalationRequest):
        # Check whether this idempotency key was already processed.
        is_replay = self.engine.has_idempotency_key(
            request.idempotency_key
        )

        result = self.engine.escalate(request)

        # An exact replay returns the existing result without
        # sending another notification or writing another audit event.
        if is_replay:
            return result

        notification = self.notification_service.send_escalation_notification(
            result=result,
            summary=request.summary,
        )

        self.audit_logger.record(
            event_type="escalation_created",
            case_id=request.case_id,
            actor_id=request.requester_id,
            outcome="success",
            details={
                "escalation_id": result.escalation_id,
                "severity": request.severity.value,
                "queue": result.queue,
                "automation_paused": result.automation_paused,
                "notification_id": notification.notification_id,
            },
        )

        return result

    def acknowledge(
        self,
        escalation_id: str,
        reviewer_id: str,
        reviewer_role: str,
        decision: Decision,
        reason: str,
    ):
        human_decision = self.approval_service.acknowledge(
            escalation_id=escalation_id,
            reviewer_id=reviewer_id,
            reviewer_role=reviewer_role,
            decision=decision,
            reason=reason,
        )

        self.audit_logger.record(
            event_type="human_decision_recorded",
            case_id=self.engine.get_result(escalation_id).case_id,
            actor_id=reviewer_id,
            outcome="success",
            details={
                "escalation_id": escalation_id,
                "decision": decision.value,
                "reason": reason,
            },
        )

        return human_decision

    def check_timeout(self, escalation_id: str):
        previous = self.engine.get_result(escalation_id)
        result = self.timer.check_timeout(escalation_id)

        # Notify and audit only when the status changes for the first time.
        if (
            previous.status == EscalationStatus.AWAITING_ACKNOWLEDGMENT
            and result.status == EscalationStatus.RE_ESCALATED
        ):
            notification = (
                self.notification_service.send_escalation_notification(
                    result=result,
                    summary=(
                        "Acknowledgment deadline expired. "
                        "This case requires secondary security review."
                    ),
                )
            )

            self.audit_logger.record(
                event_type="acknowledgment_timeout",
                case_id=result.case_id,
                actor_id="system",
                outcome="re_escalated",
                details={
                    "escalation_id": escalation_id,
                    "secondary_queue": result.queue,
                    "secondary_role": result.assigned_role,
                    "notification_id": notification.notification_id,
                },
            )

        return result

    def recover(
        self,
        escalation_id: str,
        reviewer_id: str,
        reviewer_role: str,
        decision: Decision,
        reason: str,
    ):
        case = self.recovery_service.resume_automation(
            escalation_id=escalation_id,
            reviewer_id=reviewer_id,
            reviewer_role=reviewer_role,
            decision=decision,
            reason=reason,
        )

        self.audit_logger.record(
            event_type="automation_recovered",
            case_id=case.case_id,
            actor_id=reviewer_id,
            outcome="success",
            details={
                "escalation_id": escalation_id,
                "reason": reason,
                "automation_paused": case.automation_paused,
            },
        )

        return case