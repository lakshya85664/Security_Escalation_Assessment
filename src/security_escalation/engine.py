from datetime import timedelta
from threading import RLock
from uuid import uuid4

from security_escalation.models import (
    CaseState,
    EscalationCase,
    EscalationRequest,
    EscalationResult,
    Severity,
    EscalationStatus,
    content_fingerprint,
    utc_now,
)
from security_escalation.routing import RoutingEngine
from security_escalation.case_store import CaseStore


class EscalationError(Exception):
    """Base escalation error."""


class DuplicateEscalationError(EscalationError):
    """Raised when an idempotency key is reused with different data."""


class EscalationEngine:
    def __init__(
        self,
        routing_engine: RoutingEngine,
        case_store: CaseStore,
        clock=utc_now,
    ):
        self.routing_engine = routing_engine
        self.case_store = case_store
        self.clock = clock
        self._results = {}
        self._idempotency = {}
        self._lock = RLock()

    def escalate(self, request: EscalationRequest) -> EscalationResult:
        if not isinstance(request, EscalationRequest):
            raise EscalationError("Invalid escalation request")

        for field_name in (
            "case_id",
            "requester_id",
            "summary",
            "idempotency_key",
        ):
            value = getattr(request, field_name)

            if not isinstance(value, str) or not value.strip():
                raise EscalationError(
                    f"{field_name.replace('_', ' ').title()} is required"
                )

        if not isinstance(request.severity, Severity):
            raise EscalationError("Invalid severity value")

        severity_value = request.severity.value

        fingerprint = content_fingerprint({
            "case_id": request.case_id,
            "severity": severity_value,
            "summary": request.summary,
            "requester_id": request.requester_id,
        })

        with self._lock:
            existing = self._idempotency.get(request.idempotency_key)

            if existing:
                old_fingerprint, old_result = existing

                if fingerprint != old_fingerprint:
                    raise DuplicateEscalationError(
                        "Idempotency key reused with different request data"
                    )

                return old_result

            route = self.routing_engine.route(request.severity)
            now = self.clock()

            if now.tzinfo is None or now.utcoffset() is None:
                raise EscalationError(
                    "Clock must return timezone-aware datetime"
                )

            if request.case_id in {
                case.case_id for case in self.case_store.list_cases()
            }:
                raise EscalationError("Case already exists")

            escalation_id = f"ESC-{uuid4().hex[:12].upper()}"

            deadline = now + timedelta(
                seconds=route["acknowledgment_timeout_seconds"]
            )

            result = EscalationResult(
                case_id=request.case_id,
                queue=route["queue"],
                assigned_role=route["assigned_role"],
                status=EscalationStatus.AWAITING_ACKNOWLEDGMENT,
                automation_paused=True,
                acknowledgment_deadline=deadline,
                escalation_id=escalation_id,
                created_at=now,
                policy_version=route["policy_version"],
            )

            case = EscalationCase(
                case_id=request.case_id,
                severity=request.severity,
                state=CaseState.ESCALATED,
                automation_paused=True,
                escalation_id=escalation_id,
                created_at=now,
                updated_at=now,
            )

            self.case_store.create(case)

            self._results[escalation_id] = result
            self._idempotency[request.idempotency_key] = (
                fingerprint,
                result,
            )

            return result

    def get_result(self, escalation_id: str):
        with self._lock:
            result = self._results.get(escalation_id)

            if result is None:
                raise EscalationError("Escalation does not exist")

            return result

    def update_result(self, escalation_id: str, updated_result):
        if not isinstance(updated_result, EscalationResult):
            raise EscalationError("Invalid escalation result")

        with self._lock:
            current = self.get_result(escalation_id)

            if updated_result.escalation_id != escalation_id:
                raise EscalationError("Escalation ID mismatch")

            if updated_result.case_id != current.case_id:
                raise EscalationError("Case ID mismatch")

            self._results[escalation_id] = updated_result
            return updated_result

    def has_idempotency_key(self, key: str) -> bool:
        with self._lock:
            return key in self._idempotency