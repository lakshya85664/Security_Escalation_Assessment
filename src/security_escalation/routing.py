from pathlib import Path
import yaml

from security_escalation.models import Severity


class RoutingError(Exception):
    """Raised when escalation routing is invalid."""


class RoutingEngine:
    REQUIRED_FIELDS = {
        "queue",
        "assigned_role",
        "acknowledgment_timeout_seconds",
    }

    def __init__(self, policy_path: str | Path):
        self.policy_path = Path(policy_path)
        self.policy = self._load_policy()

    def _load_policy(self):
        if not self.policy_path.exists():
            raise RoutingError("Routing policy file does not exist")

        try:
            with self.policy_path.open("r", encoding="utf-8") as file:
                data = yaml.safe_load(file)
        except yaml.YAMLError as exc:
            raise RoutingError("Invalid YAML routing policy") from exc

        if not isinstance(data, dict):
            raise RoutingError("Routing policy must be a mapping")

        policy_info = data.get("policy")
        routes = data.get("routes")
        no_response = data.get("no_response")

        if not isinstance(policy_info, dict):
            raise RoutingError("Policy metadata is required")

        if not policy_info.get("policy_id") or not policy_info.get("version"):
            raise RoutingError("Policy ID and version are required")

        if not isinstance(routes, dict):
            raise RoutingError("Routes must be a mapping")

        for severity in Severity:
            route = routes.get(severity.value)

            if not isinstance(route, dict):
                raise RoutingError(
                    f"Missing route for severity: {severity.value}"
                )

            if not self.REQUIRED_FIELDS.issubset(route):
                raise RoutingError(
                    f"Incomplete route configuration: {severity.value}"
                )

            if not isinstance(route["queue"], str) or not route["queue"].strip():
                raise RoutingError("Queue must be a non-empty string")

            if not isinstance(route["assigned_role"], str) or not route["assigned_role"].strip():
                raise RoutingError("Assigned role must be a non-empty string")

            timeout = route["acknowledgment_timeout_seconds"]

            if type(timeout) is not int or timeout <= 0:
                raise RoutingError(
                    "Acknowledgment timeout must be a positive integer"
                )

        if not isinstance(no_response, dict):
            raise RoutingError("No-response route is required")

        for field in ("queue", "assigned_role"):
            value = no_response.get(field)
            if not isinstance(value, str) or not value.strip():
                raise RoutingError(
                    f"No-response route requires a valid {field}"
                )

        return data

    @property
    def policy_id(self):
        return self.policy["policy"]["policy_id"]

    @property
    def policy_version(self):
        return self.policy["policy"]["version"]

    def route(self, severity: Severity) -> dict:
        if not isinstance(severity, Severity):
            raise RoutingError("Unsupported severity value")

        route = self.policy["routes"][severity.value]

        return {
            "severity": severity.value,
            "queue": route["queue"],
            "assigned_role": route["assigned_role"],
            "acknowledgment_timeout_seconds": (
                route["acknowledgment_timeout_seconds"]
            ),
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
        }

    def no_response_route(self) -> dict:
        route = self.policy["no_response"]

        return {
            "queue": route["queue"],
            "assigned_role": route["assigned_role"],
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
        }