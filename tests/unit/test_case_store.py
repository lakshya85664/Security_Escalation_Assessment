import pytest

from security_escalation.models import (
    CaseState,
    EscalationCase,
    Severity,
    utc_now,
)
from security_escalation.case_store import CaseStore, CaseStoreError


@pytest.fixture
def sample_case():
    now = utc_now()

    return EscalationCase(
        case_id="CASE-STORE-001",
        severity=Severity.HIGH,
        state=CaseState.ESCALATED,
        automation_paused=True,
        escalation_id="ESC-STORE-001",
        created_at=now,
        updated_at=now,
    )


def test_create_case(sample_case):
    store = CaseStore()

    result = store.create(sample_case)

    assert result == sample_case
    assert store.count() == 1


def test_reject_duplicate_case(sample_case):
    store = CaseStore()
    store.create(sample_case)

    with pytest.raises(CaseStoreError, match="already exists"):
        store.create(sample_case)


def test_get_existing_case(sample_case):
    store = CaseStore()
    store.create(sample_case)

    result = store.get(sample_case.case_id)

    assert result == sample_case


def test_get_missing_case():
    store = CaseStore()

    with pytest.raises(CaseStoreError, match="does not exist"):
        store.get("UNKNOWN")


def test_reject_invalid_case():
    store = CaseStore()

    with pytest.raises(CaseStoreError):
        store.create({"case_id": "INVALID"})


def test_update_case_increments_version(sample_case):
    store = CaseStore()
    store.create(sample_case)

    from dataclasses import replace

    updated = replace(
        sample_case,
        state=CaseState.RESOLVED,
        automation_paused=False,
        version=2,
    )

    result = store.update_case(updated)

    assert result.version == 2
    assert result.state == CaseState.RESOLVED
    assert result.automation_paused is False


def test_reject_invalid_case_version(sample_case):
    store = CaseStore()
    store.create(sample_case)

    from dataclasses import replace

    invalid = replace(sample_case, version=5)

    with pytest.raises(CaseStoreError, match="version"):
        store.update_case(invalid)


def test_update_state(sample_case):
    store = CaseStore()
    store.create(sample_case)

    updated = store.update_state(
        sample_case.case_id,
        CaseState.RESOLVED,
        automation_paused=False,
    )

    assert updated.state == CaseState.RESOLVED
    assert updated.automation_paused is False
    assert updated.version == 2


def test_reject_invalid_state(sample_case):
    store = CaseStore()
    store.create(sample_case)

    with pytest.raises(CaseStoreError, match="Invalid case state"):
        store.update_state(sample_case.case_id, "invalid")


def test_list_cases(sample_case):
    store = CaseStore()
    store.create(sample_case)

    assert len(store.list_cases()) == 1


def test_count_empty_store():
    assert CaseStore().count() == 0