
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
import hashlib
import json


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EscalationStatus(str, Enum):
    CREATED = "created"
    AWAITING_ACKNOWLEDGMENT = "awaiting_acknowledgment"
    MORE_INFO_REQUIRED = "more_info_required"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    RE_ESCALATED = "re_escalated"
    EXPIRED = "expired"
    REJECTED = "rejected"


class CaseState(str, Enum):
    OPEN = "open"
    FROZEN = "frozen"
    ESCALATED = "escalated"
    RESOLVED = "resolved"
    CLOSED = "closed"


class Decision(str, Enum):
    APPROVE = "approve"
    REJECT = "reject"
    REQUEST_MORE_INFO = "request_more_info"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class EscalationRequest:
    case_id: str
    severity: Severity
    summary: str
    requester_id: str
    idempotency_key: str
    created_at: datetime = field(default_factory=utc_now)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EscalationResult:
    case_id: str
    queue: str
    assigned_role: str
    status: EscalationStatus
    automation_paused: bool
    acknowledgment_deadline: datetime
    escalation_id: str
    created_at: datetime
    policy_version: str


@dataclass(frozen=True)
class HumanDecision:
    escalation_id: str
    reviewer_id: str
    reviewer_role: str
    decision: Decision
    reason: str
    decided_at: datetime = field(default_factory=utc_now)


@dataclass(frozen=True)
class EscalationCase:
    case_id: str
    severity: Severity
    state: CaseState
    automation_paused: bool
    escalation_id: str | None
    created_at: datetime
    updated_at: datetime
    version: int = 1


def content_fingerprint(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
