from pathlib import Path

from security_escalation.models import EscalationRequest, Severity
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
    routing = RoutingEngine("policies/escalation_routes.yaml")
    store = CaseStore()
    engine = EscalationEngine(routing, store)

    approval = ApprovalService(engine, store, engine.clock)
    timer = AcknowledgmentTimer(engine, engine.clock)

    recovery = RecoveryService(
        engine, store, {"security_supervisor"}, engine.clock
    )

    notifications = NotificationService(engine.clock)

    audit_path = Path("evidence/traces/workflow_replay_audit.jsonl")
    audit_path.parent.mkdir(parents=True, exist_ok=True)

    if audit_path.exists():
        audit_path.unlink()

    audit = AuditLogger(audit_path)

    workflow = EscalationWorkflow(
        engine, approval, timer, recovery, notifications, audit
    )

    request = EscalationRequest(
        case_id="SEC-WORKFLOW-REPLAY-001",
        severity=Severity.HIGH,
        summary="Suspicious account activity detected.",
        requester_id="security_agent_001",
        idempotency_key="WORKFLOW-REPLAY-KEY-001",
    )

    first = workflow.create_escalation(request)
    second = workflow.create_escalation(request)

    print("Same escalation:", first.escalation_id == second.escalation_id)
    print("Cases:", store.count())
    print("Notifications:", len(notifications.get_notifications()))
    print("Audit events:", len(audit.get_events()))
    print("JSONL integrity:", audit.verify_jsonl())


if __name__ == "__main__":
    main()