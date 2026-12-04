import pytest

from security_escalation.models import Severity
from security_escalation.routing import RoutingEngine, RoutingError


POLICY_PATH = "policies/escalation_routes.yaml"


@pytest.fixture
def routing():
    return RoutingEngine(POLICY_PATH)


def test_policy_metadata(routing):
    assert routing.policy_id == "security_escalation_v1"
    assert routing.policy_version == "1.0"


@pytest.mark.parametrize(
    "severity,expected_queue,expected_role,expected_timeout",
    [
        (Severity.LOW, "support_queue", "support_supervisor", 900),
        (Severity.MEDIUM, "security_review_queue", "security_analyst", 600),
        (Severity.HIGH, "security_incident_queue", "security_lead", 300),
        (Severity.CRITICAL, "security_on_call_queue", "security_supervisor", 120),
    ],
)
def test_severity_routing(
    routing,
    severity,
    expected_queue,
    expected_role,
    expected_timeout,
):
    result = routing.route(severity)

    assert result["queue"] == expected_queue
    assert result["assigned_role"] == expected_role
    assert result["acknowledgment_timeout_seconds"] == expected_timeout


def test_no_response_route(routing):
    result = routing.no_response_route()

    assert result["queue"] == "security_incident_queue"
    assert result["assigned_role"] == "security_lead"
    assert result["policy_version"] == "1.0"


def test_reject_invalid_severity(routing):
    with pytest.raises(RoutingError, match="Unsupported severity"):
        routing.route("critical")


def test_reject_missing_policy_file(tmp_path):
    missing = tmp_path / "missing.yaml"

    with pytest.raises(RoutingError, match="does not exist"):
        RoutingEngine(missing)


def test_reject_missing_no_response_route(tmp_path):
    policy = tmp_path / "policy.yaml"

    policy.write_text(
        """
policy:
  policy_id: test
  version: "1.0"
routes:
  low:
    queue: q
    assigned_role: r
    acknowledgment_timeout_seconds: 10
  medium:
    queue: q
    assigned_role: r
    acknowledgment_timeout_seconds: 10
  high:
    queue: q
    assigned_role: r
    acknowledgment_timeout_seconds: 10
  critical:
    queue: q
    assigned_role: r
    acknowledgment_timeout_seconds: 10
""",
        encoding="utf-8",
    )

    with pytest.raises(RoutingError, match="No-response route"):
        RoutingEngine(policy)


def test_reject_invalid_timeout(tmp_path):
    policy = tmp_path / "policy.yaml"

    policy.write_text(
        """
policy:
  policy_id: test
  version: "1.0"
routes:
  low:
    queue: q
    assigned_role: r
    acknowledgment_timeout_seconds: 0
  medium:
    queue: q
    assigned_role: r
    acknowledgment_timeout_seconds: 10
  high:
    queue: q
    assigned_role: r
    acknowledgment_timeout_seconds: 10
  critical:
    queue: q
    assigned_role: r
    acknowledgment_timeout_seconds: 10
no_response:
  queue: q
  assigned_role: r
""",
        encoding="utf-8",
    )

    with pytest.raises(RoutingError, match="positive integer"):
        RoutingEngine(policy)