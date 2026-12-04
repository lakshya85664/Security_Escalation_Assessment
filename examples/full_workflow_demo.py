
from pathlib import Path

from security_escalation.models import (
    EscalationRequest,
    Severity,
    Decision,
    utc_now,
)
from security_escalation.routing import RoutingEngine
from security_escalation.case_store import CaseStore
from security_escalation.engine import EscalationEngine
from security_escalation.approval import ApprovalService
from security_escalation.timer import AcknowledgmentTimer
from security_escalation.recovery import RecoveryService
from security_escalation.notifications import NotificationService
from security_escalation.audit import AuditLogger
from security_escalation.workflow import EscalationWorkflow


def main():
    print("=" * 65)
    print("SECURITY ESCALATION - END-TO-END DEMO")
    print("=" * 65)

    routing = RoutingEngine("policies/escalation_routes.yaml")
    case_store = CaseStore()

    engine = EscalationEngine(
        routing_engine=routing,
        case_store=case_store,
        clock=utc_now,
    )

    approval = ApprovalService(engine, case_store, utc_now)
    timer = AcknowledgmentTimer(engine, utc_now)

    recovery = RecoveryService(
        escalation_engine=engine,
        case_store=case_store,
        authorized_recovery_roles={"security_supervisor"},
        clock=utc_now,
    )

    notification = NotificationService(clock=utc_now)

    audit_path = Path("evidence/traces/escalation_audit.jsonl")
    audit_path.parent.mkdir(parents=True, exist_ok=True)

    if audit_path.exists():
        audit_path.unlink()

    audit = AuditLogger(audit_path)

    workflow = EscalationWorkflow(
        engine=engine,
        approval_service=approval,
        timer=timer,
        recovery_service=recovery,
        notification_service=notification,
        audit_logger=audit,
    )

    request = EscalationRequest(
        case_id="SEC-CASE-001",
        severity=Severity.CRITICAL,
        summary="Possible account takeover detected.",
        requester_id="security_agent_001",
        idempotency_key="SEC-CASE-001-REQUEST-1",
    )

    print("\n[1] Creating critical escalation")

    result = workflow.create_escalation(request)

    print("Escalation ID:", result.escalation_id)
    print("Queue:", result.queue)
    print("Assigned role:", result.assigned_role)
    print("Status:", result.status.value)
    print("Automation paused:", result.automation_paused)

    print("\n[2] Notification")

    notifications = notification.get_notifications(
        result.escalation_id
    )

    print("Notifications sent:", len(notifications))
    print("Delivery:", notifications[0].delivery_status)

    print("\n[3] Human acknowledgment")

    decision = workflow.acknowledge(
        escalation_id=result.escalation_id,
        reviewer_id="reviewer_001",
        reviewer_role="security_supervisor",
        decision=Decision.APPROVE,
        reason="Incident reviewed. Recovery is authorized.",
    )

    print("Reviewer:", decision.reviewer_id)
    print("Decision:", decision.decision.value)

    print("\n[4] Controlled recovery")

    recovered = workflow.recover(
        escalation_id=result.escalation_id,
        reviewer_id="reviewer_001",
        reviewer_role="security_supervisor",
        decision=Decision.APPROVE,
        reason="Security checks completed and recovery approved.",
    )

    print("Case state:", recovered.state.value)
    print("Automation paused:", recovered.automation_paused)
    print("Case version:", recovered.version)

    print("\n[5] Audit summary")

    events = audit.get_events("SEC-CASE-001")

    print("Total audit events:", len(events))
    print("JSONL integrity:", audit.verify_jsonl())
    print("Audit file:", audit_path)

    print("\nEND-TO-END DEMO COMPLETED")


if __name__ == "__main__":
    main()
