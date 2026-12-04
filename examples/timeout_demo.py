from datetime import datetime, timedelta, timezone

from security_escalation.models import EscalationRequest, Severity
from security_escalation.routing import RoutingEngine
from security_escalation.case_store import CaseStore
from security_escalation.engine import EscalationEngine
from security_escalation.timer import AcknowledgmentTimer


class FakeClock:
    def __init__(self):
        self.current = datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc)

    def now(self):
        return self.current

    def advance(self, seconds):
        self.current += timedelta(seconds=seconds)


def main():
    print("=" * 60)
    print("ACKNOWLEDGMENT TIMEOUT DEMO")
    print("=" * 60)

    clock = FakeClock()

    routing = RoutingEngine("policies/escalation_routes.yaml")
    store = CaseStore()

    engine = EscalationEngine(
        routing_engine=routing,
        case_store=store,
        clock=clock.now,
    )

    timer = AcknowledgmentTimer(engine, clock.now)

    request = EscalationRequest(
        case_id="SEC-TIMEOUT-001",
        severity=Severity.CRITICAL,
        summary="Possible account takeover requires review.",
        requester_id="security_agent_001",
        idempotency_key="SEC-TIMEOUT-001-REQUEST-1",
    )

    result = engine.escalate(request)

    print("\n[1] Escalation created")
    print("Escalation ID:", result.escalation_id)
    print("Initial status:", result.status.value)
    print("Acknowledgment deadline:", result.acknowledgment_deadline)

    print("\n[2] Checking before deadline")
    before_deadline = timer.check_timeout(result.escalation_id)
    print("Status:", before_deadline.status.value)

    print("\n[3] Advancing clock beyond deadline")
    clock.advance(121)

    after_deadline = timer.check_timeout(result.escalation_id)
    print("Status:", after_deadline.status.value)

    print("\n[4] Checking timeout again")
    repeated_check = timer.check_timeout(result.escalation_id)
    print("Status remains:", repeated_check.status.value)

    print("\nTIMEOUT DEMO COMPLETED")


if __name__ == "__main__":
    main()