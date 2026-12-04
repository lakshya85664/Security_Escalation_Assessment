from pathlib import Path
from datetime import datetime, timedelta, timezone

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


class FakeClock:
    def __init__(self):
        self.current = datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc)

    def now(self):
        return self.current

    def advance(self, seconds):
        self.current += timedelta(seconds=seconds)


def main():
    print("=" * 65)
    print("SECONDARY SECURITY ESCALATION WORKFLOW")
    print("=" * 65)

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

    audit_path = Path("evidence/traces/re_escalation_audit.jsonl")
    audit_path.parent.mkdir(parents=True, exist_ok=True)

    if audit_path.exists():
        audit_path.unlink()

    audit = AuditLogger(audit_path)

    workflow = EscalationWorkflow(
        engine,
        approval,
        timer,
        recovery,
        notifications,
        audit,
    )

    request = EscalationRequest(
        case_id="SEC-REESC-001",
        severity=Severity.CRITICAL,
        summary="Possible account takeover detected.",
        requester_id="security_agent_001",
        idempotency_key="SEC-REESC-001-REQUEST-1",
    )

    print("\n[1] Create primary escalation")
    result = workflow.create_escalation(request)

    print("Primary queue:", result.queue)
    print("Primary reviewer:", result.assigned_role)
    print("Initial notifications:", len(notifications.get_notifications()))

    print("\n[2] Simulate reviewer non-response")
    clock.advance(121)

    result = workflow.check_timeout(result.escalation_id)

    print("New status:", result.status.value)
    print("Secondary queue:", result.queue)
    print("Secondary reviewer:", result.assigned_role)

    print("\n[3] Verify secondary notification")
    all_notifications = notifications.get_notifications(
        result.escalation_id
    )

    print("Total notifications:", len(all_notifications))

    for item in all_notifications:
        print(
            item.recipient_queue,
            "|",
            item.recipient_role,
            "|",
            item.delivery_status,
        )

    print("\n[4] Repeat timeout check")
    workflow.check_timeout(result.escalation_id)

    print(
        "Notifications after repeated check:",
        len(notifications.get_notifications(result.escalation_id)),
    )

    print("\n[5] Verify audit trail")
    for event in audit.get_events("SEC-REESC-001"):
        print(event.event_type, "|", event.outcome)

    print("Total audit events:", len(audit.get_events()))
    print("JSONL integrity:", audit.verify_jsonl())

    print("\nRE-ESCALATION WORKFLOW COMPLETED")


if __name__ == "__main__":
    main()