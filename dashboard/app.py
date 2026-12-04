
from pathlib import Path
import sys
from datetime import datetime, timezone

import streamlit as st

# Make the src package available when running this dashboard.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from security_escalation.models import (
    EscalationRequest,
    Severity,
    Decision,
    EscalationStatus,
)
from security_escalation.routing import RoutingEngine
from security_escalation.case_store import CaseStore
from security_escalation.engine import EscalationEngine, EscalationError
from security_escalation.approval import ApprovalService, ApprovalError
from security_escalation.timer import AcknowledgmentTimer
from security_escalation.recovery import RecoveryService, RecoveryError
from security_escalation.notifications import NotificationService
from security_escalation.audit import AuditLogger


st.set_page_config(
    page_title="Security Escalation System",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ Security Escalation System")
st.caption(
    "Human-supervised security incident escalation and recovery platform"
)


def initialize_services():
    """Create demo services once per Streamlit session."""
    if "services" in st.session_state:
        return

    routing = RoutingEngine(
        PROJECT_ROOT / "policies" / "escalation_routes.yaml"
    )
    store = CaseStore()
    engine = EscalationEngine(routing, store)

    approval = ApprovalService(engine, store, lambda: datetime.now(timezone.utc))
    timer = AcknowledgmentTimer(
        engine, lambda: datetime.now(timezone.utc)
    )
    recovery = RecoveryService(
        engine,
        store,
        {"security_supervisor", "security_lead"},
        lambda: datetime.now(timezone.utc),
    )

    notification = NotificationService()
    audit = AuditLogger(
        PROJECT_ROOT / "evidence" / "traces" / "dashboard_audit.jsonl"
    )

    st.session_state.services = {
        "routing": routing,
        "store": store,
        "engine": engine,
        "approval": approval,
        "timer": timer,
        "recovery": recovery,
        "notification": notification,
        "audit": audit,
    }
    st.session_state.escalations = []


initialize_services()
services = st.session_state.services

engine = services["engine"]
store = services["store"]
approval = services["approval"]
timer = services["timer"]
recovery = services["recovery"]
notification = services["notification"]
audit = services["audit"]


def record_audit(event_type, case_id, actor_id, outcome, details=None):
    audit.record(
        event_type=event_type,
        case_id=case_id,
        actor_id=actor_id,
        outcome=outcome,
        details=details or {},
    )


def get_result(escalation_id):
    return engine.get_result(escalation_id)


def refresh():
    st.rerun()


page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "Create Escalation",
        "Human Review",
        "Timeout Monitor",
        "Recovery",
        "Audit Logs",
    ],
)

st.sidebar.divider()
st.sidebar.caption("Educational prototype")
st.sidebar.caption("Notifications are simulated.")
st.sidebar.caption("State is stored in memory per session.")


# -------------------------------------------------------------------
# Dashboard
# -------------------------------------------------------------------

if page == "Dashboard":
    st.header("Operations Overview")

    cases = store.list_cases()
    results = st.session_state.escalations

    awaiting = sum(
        1 for item in results
        if item.status == EscalationStatus.AWAITING_ACKNOWLEDGMENT
    )
    paused = sum(1 for case in cases if case.automation_paused)
    resolved = sum(1 for case in cases if case.state.value == "resolved")

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Cases", len(cases))
    col2.metric("Awaiting Review", awaiting)
    col3.metric("Automation Paused", paused)
    col4.metric("Resolved", resolved)

    st.subheader("Recent Escalations")

    if not results:
        st.info("No escalations created in this session yet.")
    else:
        rows = []
        for result in reversed(results):
            rows.append({
                "Case ID": result.case_id,
                "Escalation ID": result.escalation_id,
                "Queue": result.queue,
                "Assigned Role": result.assigned_role,
                "Status": result.status.value,
                "Automation Paused": result.automation_paused,
            })
        st.dataframe(rows, use_container_width=True, hide_index=True)

    st.subheader("Severity Routing Policy")
    routes = []
    for severity in Severity:
        route = services["routing"].route(severity)
        routes.append({
            "Severity": severity.value.upper(),
            "Queue": route["queue"],
            "Assigned Role": route["assigned_role"],
            "Acknowledgment Timeout (seconds)": (
                route["acknowledgment_timeout_seconds"]
            ),
        })
    st.dataframe(routes, use_container_width=True, hide_index=True)


# -------------------------------------------------------------------
# Create Escalation
# -------------------------------------------------------------------

elif page == "Create Escalation":
    st.header("Create Security Escalation")
    st.warning(
        "Creating an escalation pauses automation for the associated case."
    )

    with st.form("create_escalation_form"):
        case_id = st.text_input("Case ID", placeholder="CASE-1001")
        requester_id = st.text_input(
            "Requester ID", value="support-agent-001"
        )
        severity = st.selectbox(
            "Severity",
            options=[item.value for item in Severity],
            index=3,
        )
        summary = st.text_area(
            "Incident Summary",
            placeholder="Describe the suspicious activity...",
        )
        idempotency_key = st.text_input(
            "Idempotency Key",
            placeholder="unique-request-key-1001",
        )

        submitted = st.form_submit_button(
            "Create Escalation",
            type="primary",
        )

    if submitted:
        try:
            request = EscalationRequest(
                case_id=case_id.strip(),
                severity=Severity(severity),
                summary=summary.strip(),
                requester_id=requester_id.strip(),
                idempotency_key=idempotency_key.strip(),
            )

            result = engine.escalate(request)

            notification_result = notification.send_escalation_notification(
                result,
                summary.strip(),
            )

            record_audit(
                event_type="escalation_created",
                case_id=result.case_id,
                actor_id=requester_id.strip(),
                outcome="success",
                details={
                    "escalation_id": result.escalation_id,
                    "severity": severity,
                    "queue": result.queue,
                    "automation_paused": True,
                    "notification_id": notification_result.notification_id,
                },
            )

            st.session_state.escalations.append(result)

            st.success("Escalation created successfully.")
            st.write("Escalation ID:", result.escalation_id)
            st.write("Assigned queue:", result.queue)
            st.write("Assigned role:", result.assigned_role)
            st.write("Acknowledgment deadline:", result.acknowledgment_deadline)
            st.info("Automation is paused pending human review.")

        except (EscalationError, ValueError, Exception) as exc:
            st.error(f"Could not create escalation: {exc}")


# -------------------------------------------------------------------
# Human Review
# -------------------------------------------------------------------

elif page == "Human Review":
    st.header("Human Review")

    pending = [
        item for item in st.session_state.escalations
        if item.status == EscalationStatus.AWAITING_ACKNOWLEDGMENT
    ]

    if not pending:
        st.info("There are no escalations awaiting acknowledgment.")
    else:
        selected_id = st.selectbox(
            "Select escalation",
            options=[item.escalation_id for item in pending],
        )
        result = get_result(selected_id)

        st.write("**Case:**", result.case_id)
        st.write("**Assigned role:**", result.assigned_role)
        st.write("**Queue:**", result.queue)
        st.write("**Deadline:**", result.acknowledgment_deadline)

        with st.form("human_review_form"):
            reviewer_id = st.text_input("Reviewer ID")
            reviewer_role = st.text_input(
                "Reviewer role", value=result.assigned_role
            )
            decision = st.selectbox(
                "Decision",
                [
                    Decision.APPROVE.value,
                    Decision.REJECT.value,
                    Decision.REQUEST_MORE_INFO.value,
                ],
            )
            reason = st.text_area("Decision reason")
            submitted = st.form_submit_button(
                "Submit Human Decision",
                type="primary",
            )

        if submitted:
            try:
                human_decision = approval.acknowledge(
                    selected_id,
                    reviewer_id,
                    reviewer_role,
                    Decision(decision),
                    reason,
                )

                record_audit(
                    event_type="human_decision",
                    case_id=result.case_id,
                    actor_id=reviewer_id,
                    outcome=human_decision.decision.value,
                    details={
                        "escalation_id": selected_id,
                        "reviewer_role": reviewer_role,
                        "reason": reason,
                    },
                )

                st.success(
                    f"Decision recorded: {human_decision.decision.value}"
                )
                refresh()

            except (ApprovalError, Exception) as exc:
                st.error(f"Review failed: {exc}")

    st.divider()
    st.subheader("Provide Additional Information")

    waiting_for_info = [
        item for item in st.session_state.escalations
        if item.status == EscalationStatus.MORE_INFO_REQUIRED
    ]

    if not waiting_for_info:
        st.info("No escalation is currently waiting for additional information.")
    else:
        info_id = st.selectbox(
            "Escalation requiring information",
            options=[item.escalation_id for item in waiting_for_info],
        )

        with st.form("additional_info_form"):
            requester = st.text_input("Requester ID")
            information = st.text_area("Additional information")
            submit_info = st.form_submit_button("Submit Information")

        if submit_info:
            try:
                approval.provide_additional_information(
                    info_id,
                    requester,
                    information,
                )
                record_audit(
                    event_type="additional_information_submitted",
                    case_id=get_result(info_id).case_id,
                    actor_id=requester,
                    outcome="success",
                    details={"escalation_id": info_id},
                )
                st.success("Information submitted. Escalation is awaiting review again.")
                refresh()
            except (ApprovalError, Exception) as exc:
                st.error(f"Could not submit information: {exc}")


# -------------------------------------------------------------------
# Timeout Monitor
# -------------------------------------------------------------------

elif page == "Timeout Monitor":
    st.header("Acknowledgment Timeout Monitor")
    st.write(
        "Check whether pending escalations have exceeded their acknowledgment deadline."
    )

    if st.button("Check All Acknowledgment Deadlines", type="primary"):
        transitions = []

        for previous in list(st.session_state.escalations):
            if previous.status != EscalationStatus.AWAITING_ACKNOWLEDGMENT:
                continue

            try:
                updated = timer.check_timeout(previous.escalation_id)

                if updated.status == EscalationStatus.RE_ESCALATED:
                    notification.send_escalation_notification(
                        updated,
                        "Acknowledgment deadline expired. Escalation rerouted.",
                    )
                    record_audit(
                        event_type="acknowledgment_timeout",
                        case_id=updated.case_id,
                        actor_id="timeout-monitor",
                        outcome="re_escalated",
                        details={
                            "escalation_id": updated.escalation_id,
                            "queue": updated.queue,
                        },
                    )
                    transitions.append(updated.escalation_id)

            except Exception as exc:
                st.error(f"Timeout check failed: {exc}")

        if transitions:
            st.warning(
                f"{len(transitions)} escalation(s) were re-escalated."
            )
        else:
            st.success("No acknowledgment timeouts detected.")

        refresh()

    st.subheader("Current Escalation Deadlines")
    rows = [
        {
            "Escalation ID": item.escalation_id,
            "Case ID": item.case_id,
            "Status": item.status.value,
            "Deadline": item.acknowledgment_deadline,
        }
        for item in st.session_state.escalations
    ]
    if rows:
        st.dataframe(rows, use_container_width=True, hide_index=True)
    else:
        st.info("No escalation deadlines to display.")


# -------------------------------------------------------------------
# Recovery
# -------------------------------------------------------------------

elif page == "Recovery":
    st.header("Authorized Automation Recovery")
    st.warning(
        "Only an authorized reviewer can resume automation after approval."
    )

    approved = [
        item for item in st.session_state.escalations
        if item.status == EscalationStatus.ACKNOWLEDGED
    ]

    if not approved:
        st.info("No approved escalations are waiting for recovery.")
    else:
        selected_id = st.selectbox(
            "Approved escalation",
            options=[item.escalation_id for item in approved],
        )

        with st.form("recovery_form"):
            reviewer_id = st.text_input("Recovery reviewer ID")
            reviewer_role = st.selectbox(
                "Recovery role",
                ["security_supervisor", "security_lead"],
            )
            reason = st.text_area("Recovery justification")
            confirm = st.checkbox(
                "I confirm that recovery checks have been completed."
            )
            submitted = st.form_submit_button(
                "Resume Automation",
                type="primary",
            )

        if submitted:
            if not confirm:
                st.error("Please confirm recovery checks before proceeding.")
            else:
                try:
                    recovered = recovery.resume_automation(
                        selected_id,
                        reviewer_id,
                        reviewer_role,
                        Decision.APPROVE,
                        reason,
                    )

                    record_audit(
                        event_type="automation_recovered",
                        case_id=recovered.case_id,
                        actor_id=reviewer_id,
                        outcome="success",
                        details={
                            "escalation_id": selected_id,
                            "reviewer_role": reviewer_role,
                        },
                    )

                    st.success(
                        f"Automation resumed for case {recovered.case_id}."
                    )
                    refresh()

                except (RecoveryError, Exception) as exc:
                    st.error(f"Recovery failed: {exc}")


# -------------------------------------------------------------------
# Audit Logs
# -------------------------------------------------------------------

elif page == "Audit Logs":
    st.header("Audit Trail")

    events = audit.get_events()

    st.metric("Audit Events", len(events))

    if events:
        rows = [
            {
                "Event ID": event.event_id,
                "Event Type": event.event_type,
                "Case ID": event.case_id,
                "Actor": event.actor_id,
                "Outcome": event.outcome,
                "Timestamp": event.timestamp,
                "Details": str(event.details),
            }
            for event in reversed(events)
        ]

        st.dataframe(rows, use_container_width=True, hide_index=True)

        if audit.verify_jsonl():
            st.success("Audit JSONL integrity check passed.")
        else:
            st.error("Audit JSONL integrity check failed.")
    else:
        st.info("No audit events recorded in this session.")
