from dataclasses import replace

from security_escalation.models import EscalationStatus
from security_escalation.engine import EscalationEngine


class TimerError(Exception):
    """Raised when timeout processing fails."""


class AcknowledgmentTimer:
    def __init__(self, escalation_engine: EscalationEngine, clock):
        self.engine = escalation_engine
        self.clock = clock

    def check_timeout(self, escalation_id: str):
        result = self.engine.get_result(escalation_id)

        if result.status != EscalationStatus.AWAITING_ACKNOWLEDGMENT:
            return result

        now = self.clock()

        if now.tzinfo is None or now.utcoffset() is None:
            raise TimerError("Clock must return timezone-aware datetime")

        if now < result.acknowledgment_deadline:
            return result

        fallback = self.engine.routing_engine.no_response_route()

        updated = replace(
            result,
            status=EscalationStatus.RE_ESCALATED,
            queue=fallback["queue"],
            assigned_role=fallback["assigned_role"],
            policy_version=fallback["policy_version"],
        )

        self.engine.update_result(escalation_id, updated)

        return updated

    def check_all_timeouts(self):
        results = []

        for escalation_id in list(self.engine._results):
            results.append(self.check_timeout(escalation_id))

        return results