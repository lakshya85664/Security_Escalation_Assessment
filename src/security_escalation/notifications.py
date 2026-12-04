
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import RLock
from uuid import uuid4


class NotificationError(Exception):
    """Raised when notification processing fails."""


@dataclass(frozen=True)
class Notification:
    notification_id: str
    escalation_id: str
    case_id: str
    recipient_queue: str
    recipient_role: str
    message: str
    created_at: datetime
    delivery_status: str


class NotificationService:
    def __init__(self, clock=None):
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.notifications = []
        self._lock = RLock()

    def send_escalation_notification(self, result, summary: str):
        if not summary.strip():
            raise NotificationError("Notification summary is required")

        notification = Notification(
            notification_id=f"NOTIFY-{uuid4().hex[:10].upper()}",
            escalation_id=result.escalation_id,
            case_id=result.case_id,
            recipient_queue=result.queue,
            recipient_role=result.assigned_role,
            message=summary,
            created_at=self.clock(),
            delivery_status="simulated_sent",
        )

        with self._lock:
            self.notifications.append(notification)

        return notification

    def get_notifications(self, escalation_id=None):
        with self._lock:
            if escalation_id is None:
                return list(self.notifications)

            return [
                item for item in self.notifications
                if item.escalation_id == escalation_id
            ]
