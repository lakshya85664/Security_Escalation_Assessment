from dataclasses import replace
from datetime import datetime, timezone
from threading import RLock

from security_escalation.models import (
    CaseState,
    EscalationCase,
)


class CaseStoreError(Exception):
    """Raised when case storage operations are invalid."""


class CaseStore:
    def __init__(self):
        self._cases = {}
        self._lock = RLock()

    def create(self, case: EscalationCase) -> EscalationCase:
        if not isinstance(case, EscalationCase):
            raise CaseStoreError("A valid escalation case is required")

        with self._lock:
            if case.case_id in self._cases:
                raise CaseStoreError("Case already exists")

            self._cases[case.case_id] = case
            return case

    def get(self, case_id: str) -> EscalationCase:
        with self._lock:
            case = self._cases.get(case_id)

            if case is None:
                raise CaseStoreError("Case does not exist")

            return case

    def update_case(self, case: EscalationCase) -> EscalationCase:
        if not isinstance(case, EscalationCase):
            raise CaseStoreError("A valid escalation case is required")

        with self._lock:
            current = self._cases.get(case.case_id)

            if current is None:
                raise CaseStoreError("Case does not exist")

            if case.version != current.version + 1:
                raise CaseStoreError("Invalid case version")

            self._cases[case.case_id] = case
            return case

    def update_state(
        self,
        case_id: str,
        new_state: CaseState,
        automation_paused: bool | None = None,
    ) -> EscalationCase:
        if not isinstance(new_state, CaseState):
            raise CaseStoreError("Invalid case state")

        with self._lock:
            current = self.get(case_id)

            updated = replace(
                current,
                state=new_state,
                automation_paused=(
                    current.automation_paused
                    if automation_paused is None
                    else automation_paused
                ),
                updated_at=datetime.now(timezone.utc),
                version=current.version + 1,
            )

            self._cases[case_id] = updated
            return updated

    def list_cases(self):
        with self._lock:
            return list(self._cases.values())

    def count(self):
        with self._lock:
            return len(self._cases)