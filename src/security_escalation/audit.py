import json
import re

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from threading import RLock
from uuid import uuid4


class AuditError(Exception):
    """Raised when audit logging fails."""


@dataclass(frozen=True)
class AuditEvent:
    event_id: str
    event_type: str
    case_id: str
    actor_id: str
    outcome: str
    timestamp: str
    details: dict


class AuditLogger:
    REDACTED = "[REDACTED]"

    SENSITIVE_KEY_PARTS = {
        "password",
        "passwd",
        "credential",
        "token",
        "secret",
        "apikey",
        "authorization",
        "accesskey",
        "refreshkey",
        "customerid",
        "customeridentifier",
        "accountnumber",
        "accountid",
        "email",
        "phone",
        "phonenumber",
        "ssn",
        "nationalid",
        "dateofbirth",
    }

    def __init__(self, output_path: str | Path):
        self.output_path = Path(output_path)
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self.events = []

    @classmethod
    def _redact_value(cls, value):
        if isinstance(value, Mapping):
            sanitized = {}

            for key, nested_value in value.items():
                normalized_key = re.sub(
                    r"[^a-z0-9]",
                    "",
                    str(key).lower(),
                )

                is_sensitive = any(
                    sensitive in normalized_key
                    for sensitive in cls.SENSITIVE_KEY_PARTS
                )

                sanitized[key] = (
                    cls.REDACTED
                    if is_sensitive
                    else cls._redact_value(nested_value)
                )

            return sanitized

        if isinstance(value, list):
            return [cls._redact_value(item) for item in value]

        if isinstance(value, tuple):
            return tuple(cls._redact_value(item) for item in value)

        return value

    def record(
        self,
        event_type: str,
        case_id: str,
        actor_id: str,
        outcome: str,
        details: dict | None = None,
    ):
        if not event_type or not case_id or not actor_id or not outcome:
            raise AuditError("Audit event fields cannot be empty")

        if details is not None and not isinstance(details, dict):
            raise AuditError("Audit details must be a dictionary")

        sanitized_details = self._redact_value(details or {})

        event = AuditEvent(
            event_id=f"AUD-{uuid4().hex[:12].upper()}",
            event_type=event_type,
            case_id=case_id,
            actor_id=actor_id,
            outcome=outcome,
            timestamp=datetime.now().astimezone().isoformat(),
            details=sanitized_details,
        )

        with self._lock:
            try:
                with self.output_path.open("a", encoding="utf-8") as file:
                    file.write(
                        json.dumps(asdict(event), sort_keys=True) + "\n"
                    )
            except OSError as exc:
                raise AuditError("Could not persist audit event") from exc

            self.events.append(event)

        return event

    def get_events(self, case_id: str | None = None):
        with self._lock:
            if case_id is None:
                return list(self.events)

            return [
                event for event in self.events
                if event.case_id == case_id
            ]

    def verify_jsonl(self):
        if not self.output_path.exists():
            return True

        try:
            with self.output_path.open("r", encoding="utf-8") as file:
                for line in file:
                    json.loads(line)
        except (OSError, json.JSONDecodeError):
            return False

        return True