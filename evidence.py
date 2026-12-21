import re
remediation_kb = {

    "E55": {
        "incident": "Kernel memory translation failure",
        "risk": "HIGH",
        "diagnostic_actions": [
            "Review kernel error logs",
            "Inspect memory health indicators",
            "Check hardware diagnostic reports",
            "Investigate recent configuration changes"
        ],
        "recovery_action": "Simulate controlled node isolation",
        "approval_required": True
    },

    "E33": {
        "incident": "Socket communication failure",
        "risk": "MEDIUM",
        "diagnostic_actions": [
            "Inspect socket connection status",
            "Review communication service logs",
            "Check network availability",
            "Inspect connection timeout statistics"
        ],
        "recovery_action": "Simulate service reconnection",
        "approval_required": True
    }
}

def remediation_planner(facts):

    event_id = facts["event_id"]

    plan = remediation_kb.get(event_id)

    if plan is None:
        return {
            "event_id": event_id,
            "status": "MANUAL_REVIEW_REQUIRED"
        }

    return {
        "event_id": event_id,
        "node": facts["target_node"],
        "occurrences": facts["total_occurrences"],
        "risk": plan["risk"],
        "diagnostics": plan["diagnostic_actions"],
        "proposed_action": plan["recovery_action"],
        "approval_required": True,
        "status": "PENDING_APPROVAL"
    }

def create_simulated_environment(plan):

    return {
        "event_id": plan["event_id"],
        "node": plan["node"],
        "service_available": False,
        "connection_active": False,
        "node_isolated": False,
        "mode": "SIMULATION"
    }

def execute_simulated_recovery(
    plan,
    decision,
    environment,
    simulate_failure=False
):

    environment = environment.copy()

    if decision != "APPROVED":
        return environment, "NOT_EXECUTED"

    if simulate_failure:
        return environment, "SIMULATED_FAILURE"

    event_id = plan["event_id"]

    if event_id == "E33":

        environment["connection_active"] = True
        environment["service_available"] = True

    elif event_id == "E55":

        environment["node_isolated"] = True

    else:
        return environment, "UNSUPPORTED_ACTION"

    return environment, "SIMULATED_EXECUTION"

def verify_recovery(environment, execution_status):

    if execution_status == "NOT_EXECUTED":
        return "NOT_EXECUTED"

    if execution_status != "SIMULATED_EXECUTION":
        return "ESCALATE"

    event_id = environment["event_id"]

    if event_id == "E33":

        if (
            environment["connection_active"]
            and environment["service_available"]
        ):
            return "SIMULATED_RECOVERY_VERIFIED"

    elif event_id == "E55":

        if environment["node_isolated"]:
            return "SIMULATED_CONTAINMENT_VERIFIED"

    return "ESCALATE"

def validate_technical_analysis(text):

    violations = []

    if not text.strip():
        violations.append("Empty analysis")

    if re.search(r"\d", text):
        violations.append(
            "Numerical content detected"
        )

    prohibited_claims = [
        "root cause is confirmed",
        "root cause has been confirmed",
        "successfully resolved",
        "recovery completed",
        "hardware failure is confirmed"
    ]

    for phrase in prohibited_claims:

        if phrase in text.lower():
            violations.append(
                f"Unsupported claim: {phrase}"
            )

    return {
        "passed": len(violations) == 0,
        "violations": violations
    }

def evaluate_timestamps(report, facts):

    generated = set(
        map(int, re.findall(r"\b\d{10}\b", report))
    )

    actual = set(facts["all_timestamps"])

    tp = len(generated & actual)
    fp = len(generated - actual)
    fn = len(actual - generated)

    precision = tp / (tp + fp) if tp + fp else 0

    recall = tp / (tp + fn) if tp + fn else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )

    return {
        "precision": round(precision * 100, 2),
        "recall": round(recall * 100, 2),
        "f1_score": round(f1 * 100, 2),
        "hallucinated": sorted(generated - actual),
        "missing": sorted(actual - generated)
    }
def operation_match(question, message):
    q=question.lower()
    msg=message.lower()
    if not re.search(r"chdir|chang\w* (?:its |the )?(?:working )?(?:directory|folders?)",q):
        return True
    if "chdir" not in msg:
        return False
    if "input/output" in q or "input output" in q or "i/o" in q:
        return "input/output" in msg
    if any(k in q for k in ("missing","does not exist","no such")):
        return "no such" in msg
    return True

def evidence_note(facts):
    """Render known symptoms without asserting a cause."""
    notes = {
        "E55": ("The kernel recorded a data address translation interrupt. This log does not identify a failed memory module.", "Compare kernel traces and workload changes on the affected node."),
        "E33": ("The control stream could not supply a complete message prefix. The read failure alone does not establish why the connection failed.", "Compare client and peer logs at each recorded time."),
        "E36": ("The login process reported an input/output error while changing directories.", "Review filesystem and mount logs for that path."),
        "E37": ("The login process could not find the requested directory.", "Check whether the path and its parent directories existed at login.")
    }
    explanation, check = notes.get(facts["event_id"], (
        "The records share an event template. The log message describes the observed symptom and cannot establish a common cause.",
        "Compare surrounding records on the same node with service logs."))
    return f"## Technical Explanation (rule-based)\n\n{explanation}\n\n## Recommended Diagnostic Actions\n\n{check}\n\nRoot cause unconfirmed. Generated analysis did not pass validation."
