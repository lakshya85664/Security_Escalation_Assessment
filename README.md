
# Security Escalation System

A human-supervised security escalation platform that detects and routes security incidents, pauses automated actions, requests human acknowledgment, and permits controlled recovery after authorization.

## 1. Project Overview

The Security Escalation System demonstrates how autonomous support agents can safely respond to potentially high-risk security events.

When a possible account takeover or suspicious activity is detected, the system:

- Creates a security escalation.
- Pauses automation for the affected case.
- Routes the incident according to severity.
- Assigns an appropriate reviewer role.
- Sets an acknowledgment deadline.
- Sends a simulated notification.
- Re-escalates incidents when acknowledgment times out.
- Requires an authorized human decision before recovery.
- Maintains an audit trail of important actions.

The project is an educational prototype, not a production security incident response service.

## 2. Key Features

### Severity-Based Routing

| Severity | Queue | Assigned Role | Timeout |
|---|---|---|---:|
| Low | support_queue | support_supervisor | 900 seconds |
| Medium | security_review_queue | security_analyst | 600 seconds |
| High | security_incident_queue | security_lead | 300 seconds |
| Critical | security_on_call_queue | security_supervisor | 120 seconds |

### Human Supervision

- Reviewer authorization based on assigned role.
- Approval and rejection decisions.
- Request-more-information workflow.
- Required decision reasons.
- Acknowledgment deadline enforcement.

### Timeout and Re-escalation

- Monitors acknowledgment deadlines.
- Routes unanswered escalations to a fallback security queue.
- Sends a simulated secondary notification.
- Prevents repeated timeout processing from generating duplicate transitions.

### Controlled Recovery

- Requires an approved human decision.
- Checks reviewer authorization.
- Requires a recovery justification.
- Resumes automation only after successful authorization.
- Tracks case state and version changes.

### Reliability and Security

- Idempotency protection.
- Duplicate case prevention.
- Timezone-aware timestamps.
- Structured audit logging.
- Sensitive-key redaction in audit details.
- JSON request and response schemas.

### Streamlit Dashboard

The dashboard provides:

1. Operations Dashboard
2. Create Escalation
3. Human Review
4. Timeout Monitor
5. Recovery
6. Audit Logs

## 3. Technology Stack

- Python 3.13
- Streamlit
- PyYAML
- JSON Schema / jsonschema
- pytest
- Dataclasses
- Threading locks
- JSONL audit logging

## 4. Project Structure

```text
Security_Escalation_Assessment/
│
├── dashboard/
│   └── app.py
│
├── evidence/
│   ├── snapshots/
│   └── traces/
│
├── examples/
│
├── policies/
│   └── escalation_routes.yaml
│
├── schemas/
│   ├── escalation_request.schema.json
│   └── escalation_result.schema.json
│
├── src/
│   └── security_escalation/
│       ├── __init__.py
│       ├── models.py
│       ├── routing.py
│       ├── case_store.py
│       ├── engine.py
│       ├── approval.py
│       ├── timer.py
│       ├── recovery.py
│       ├── notifications.py
│       ├── audit.py
│       └── workflow.py
│
├── tests/
│   ├── unit/
│   ├── routing/
│   ├── timer/
│   └── workflow/
│
├── .gitignore
├── pyproject.toml
├── requirements.txt
├── requirements-dev.txt
└── README.md
```

## 5. Installation

### Step 1: Open the project directory

```cmd
cd /d E:\Tayana_Projects\Human_Supervision\Security_Escalation_Assessment
```

### Step 2: Create a virtual environment

```cmd
python -m venv .venv
```

### Step 3: Activate the environment

```cmd
.venv\Scripts\activate
```

### Step 4: Install dependencies

```cmd
python -m pip install -r requirements-dev.txt
```

## 6. Running the Project

### Run the Streamlit Dashboard

```cmd
python -m streamlit run dashboard\app.py
```

Open the local URL displayed in the terminal.

### Run Example Demonstrations

```cmd
python examples\full_workflow_demo.py
python examples\timeout_demo.py
python examples\re_escalation_workflow_demo.py
python examples\replay_demo.py
python examples\workflow_replay_demo.py
```

Run a demonstration only if its corresponding example file exists in the project.

## 7. Running Tests

Run the complete test suite:

```cmd
python -m pytest -q
```

The project has passed **120 automated tests** at the time of this README update.

Test coverage includes:

- Data models and validation.
- Case storage.
- Severity-based routing.
- Approval authorization.
- Acknowledgment timeouts.
- Recovery controls.
- Notification behavior.
- Audit logging and privacy.
- Escalation idempotency.
- Workflow integration.

## 8. Security and Safety Design

The system follows a human-supervision-first approach.

When a high-risk event is escalated, automation is paused rather than allowing the agent to continue independently.

A human reviewer must acknowledge the escalation. Recovery requires an explicit approval, an authorized reviewer role, and a reason.

Idempotency prevents an identical request from creating duplicate cases. Reusing an idempotency key with different request data is rejected.

Audit details redact configured sensitive field names. This is key-based redaction, not comprehensive detection of personal information in free-text content.

## 9. Limitations

This project is an educational prototype.

- Case and escalation state is held in memory.
- Notifications are simulated.
- The dashboard uses session state and does not provide durable distributed storage.
- Authentication is not integrated with an identity provider.
- Reviewer roles are checked by application logic, not an enterprise identity system.
- Audit logs are not cryptographically tamper-proof.
- Free-text sensitive information requires additional protection.
- Production deployment would require persistent storage, secure authentication, monitoring, alert delivery, and operational security controls.

Do not enter real customer or security incident data into the demonstration.

## 10. Learning Outcomes

This assessment demonstrates:

- Human-in-the-loop agent architecture.
- Severity-based routing.
- Escalation and timeout management.
- Authorization and approval gates.
- Idempotency and duplicate protection.
- Recovery workflows.
- Auditability and privacy-aware logging.
- Testing and dashboard integration.

## 11. Reflection

Building the Security Escalation System helped me understand why human supervision is essential when autonomous agents operate in security-sensitive environments. An AI agent can identify suspicious patterns and initiate an escalation, but it should not independently make every high-impact decision. The system therefore pauses automation and transfers responsibility to an authorized human reviewer.

One of the most important concepts I implemented was severity-based routing. Different levels of incidents require different queues, reviewer roles, and acknowledgment deadlines. This helped me understand how policy-driven routing can make escalation workflows predictable and consistent.

I also learned the importance of acknowledgment timers and re-escalation. A security incident should not remain unattended indefinitely. When a reviewer does not respond before the configured deadline, the system redirects the escalation to a fallback security queue.

Implementing approval and recovery controls improved my understanding of authorization boundaries. Approving an escalation and resuming automation are separate operations. Recovery requires an authorized role, an explicit approval, and a documented reason. The request-more-information workflow also demonstrated how a human decision can temporarily pause the approval process until additional evidence is supplied.

Another important learning outcome was reliability engineering. Idempotency keys, duplicate-case prevention, timezone-aware timestamps, and automated tests help prevent inconsistent workflow behavior. Audit logging and sensitive-field redaction introduced me to accountability and privacy considerations.

Finally, building the Streamlit dashboard helped me connect backend services with a practical interface for creating incidents, reviewing escalations, monitoring deadlines, and recovering automation.

Overall, this project strengthened my understanding of human-in-the-loop systems, security escalation, policy-driven workflows, authorization, and responsible agent development. It also taught me that a working prototype must clearly communicate its limitations before being considered for production use.

## 12. Conclusion

The Security Escalation System demonstrates a controlled approach to handling high-risk agent activities. By combining automated routing with human acknowledgment, timeout handling, authorization, recovery, and audit logging, the project provides a foundation for understanding safer autonomous agent workflows.
