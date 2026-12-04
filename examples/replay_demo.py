from security_escalation.models import EscalationRequest, Severity
from security_escalation.routing import RoutingEngine
from security_escalation.case_store import CaseStore
from security_escalation.engine import (
    EscalationEngine,
    DuplicateEscalationError,
)


def main():
    print("=" * 60)
    print("DUPLICATE AND REPLAY PROTECTION DEMO")
    print("=" * 60)

    routing = RoutingEngine("policies/escalation_routes.yaml")
    store = CaseStore()
    engine = EscalationEngine(routing, store)

    request = EscalationRequest(
        case_id="SEC-REPLAY-001",
        severity=Severity.HIGH,
        summary="Suspicious account activity detected.",
        requester_id="security_agent_001",
        idempotency_key="REPLAY-KEY-001",
    )

    print("\n[1] First request")
    first = engine.escalate(request)
    print("Escalation ID:", first.escalation_id)
    print("Cases stored:", store.count())

    print("\n[2] Exact replay")
    second = engine.escalate(request)
    print("Escalation ID:", second.escalation_id)
    print("Same escalation:", first.escalation_id == second.escalation_id)
    print("Cases stored:", store.count())

    print("\n[3] Reuse key with different request data")
    modified_request = EscalationRequest(
        case_id="SEC-REPLAY-002",
        severity=Severity.CRITICAL,
        summary="Different security incident.",
        requester_id="security_agent_001",
        idempotency_key="REPLAY-KEY-001",
    )

    try:
        engine.escalate(modified_request)
        print("ERROR: Modified replay was accepted")
    except DuplicateEscalationError as exc:
        print("Correctly rejected:", str(exc))

    print("\n[4] Final storage verification")
    print("Cases stored:", store.count())
    print("Original result unchanged:", engine.get_result(first.escalation_id) == first)

    print("\nREPLAY PROTECTION DEMO COMPLETED")


if __name__ == "__main__":
    main()