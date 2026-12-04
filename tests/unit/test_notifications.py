import pytest
from datetime import datetime, timezone

from security_escalation.models import (
    EscalationResult,
    EscalationStatus,
)
from security_escalation.notifications import (
    NotificationService,
    NotificationError,
)


@pytest.fixture
def sample_result():
    now = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)

    return EscalationResult(
        case_id="NOTIFY-001",
        queue="security_on_call_queue",
        assigned_role="security_supervisor",
        status=EscalationStatus.AWAITING_ACKNOWLEDGMENT,
        automation_paused=True,
        acknowledgment_deadline=now,
        escalation_id="ESC-NOTIFY-001",
        created_at=now,
        policy_version="1.0",
    )


def test_send_notification(sample_result):
    service = NotificationService()

    notification = service.send_escalation_notification(
        sample_result,
        "Security review required.",
    )

    assert notification.case_id == "NOTIFY-001"
    assert notification.delivery_status == "simulated_sent"


def test_notification_has_correct_recipient(sample_result):
    service = NotificationService()

    notification = service.send_escalation_notification(
        sample_result,
        "Review required.",
    )

    assert notification.recipient_queue == "security_on_call_queue"
    assert notification.recipient_role == "security_supervisor"


def test_notification_has_unique_id(sample_result):
    service = NotificationService()

    first = service.send_escalation_notification(
        sample_result,
        "First notification.",
    )
    second = service.send_escalation_notification(
        sample_result,
        "Second notification.",
    )

    assert first.notification_id != second.notification_id


def test_reject_empty_notification_summary(sample_result):
    service = NotificationService()

    with pytest.raises(NotificationError, match="summary"):
        service.send_escalation_notification(sample_result, "")


def test_get_notifications_by_escalation(sample_result):
    service = NotificationService()

    service.send_escalation_notification(
        sample_result,
        "Review required.",
    )

    results = service.get_notifications("ESC-NOTIFY-001")

    assert len(results) == 1
    assert results[0].escalation_id == "ESC-NOTIFY-001"


def test_get_notifications_returns_empty_for_unknown_id(sample_result):
    service = NotificationService()

    service.send_escalation_notification(
        sample_result,
        "Review required.",
    )

    assert service.get_notifications("UNKNOWN") == []


def test_get_all_notifications(sample_result):
    service = NotificationService()

    service.send_escalation_notification(
        sample_result,
        "First notification.",
    )
    service.send_escalation_notification(
        sample_result,
        "Second notification.",
    )

    assert len(service.get_notifications()) == 2


def test_notification_uses_injected_clock(sample_result):
    fixed_time = datetime(
        2026, 12, 4, 12, 30, tzinfo=timezone.utc
    )

    service = NotificationService(clock=lambda: fixed_time)

    notification = service.send_escalation_notification(
        sample_result,
        "Review required.",
    )

    assert notification.created_at == fixed_time