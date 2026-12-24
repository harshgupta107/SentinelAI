import gradio as gr
import matplotlib.pyplot as plt
import pandas as pd, time, json
from datetime import datetime
from memory_scan import broad_memory, memory_report, MEMORY
from workflow import db_lock, conn, run_sentinel, df_clean, relevance_gate
from evidence import remediation_planner,create_simulated_environment,execute_simulated_recovery,verify_recovery
def create_analytics():

    fig, axes = plt.subplots(
        2, 2,
        figsize=(14, 9)
    )

    # Normal vs alert logs
    counts = df_clean["Anomaly"].value_counts().reindex(
        [0, 1], fill_value=0
    )

    axes[0, 0].pie(
        counts,
        labels=["Normal", "Alert"],
        colors=["#10B981", "#EF4444"],
        autopct="%1.1f%%",
        startangle=90
    )

    axes[0, 0].set_title(
        "System Log Distribution"
    )

    # Severity
    severity = df_clean["Level"].value_counts()

    severity.plot(
        kind="bar",
        ax=axes[0, 1],
        color="#3B82F6"
    )

    axes[0, 1].set_title("Severity Distribution")
    axes[0, 1].tick_params(axis="x", rotation=30)

    # Alert categories
    alerts = df_clean[
        df_clean["Anomaly"] == 1
    ]["Label"].value_counts()

    alerts.plot(
        kind="barh",
        ax=axes[1, 0],
        color="#F59E0B"
    )

    axes[1, 0].set_title("Alert Categories")

    # Most affected nodes
    nodes = df_clean[
        (df_clean["Anomaly"] == 1) &
        (df_clean["Node"] != "Unknown")
    ]["Node"].value_counts().head(8)

    nodes.plot(
        kind="barh",
        ax=axes[1, 1],
        color="#8B5CF6"
    )

    axes[1, 1].set_title("Top Affected Nodes")

    plt.tight_layout()

    return fig

def get_incident_history():

    with db_lock:

        return pd.read_sql_query(
            """
            SELECT
                id,
                created_at,
                event_id,
                node_id,
                error_message,
                occurrences,
                fatal_count,
                verification_status
            FROM incidents
            ORDER BY id DESC
            """,
            conn
        )

def get_audit_history():

    with db_lock:

        return pd.read_sql_query(
            """
            SELECT
                id,
                incident_id,
                event_id,
                node_id,
                risk,
                decision,
                execution_status,
                created_at
            FROM remediation_audit
            ORDER BY id DESC
            """,
            conn
        )

def dashboard_investigation(
    question,
    progress=gr.Progress()
):

    if not question.strip():
        raise gr.Error("Please enter an investigation question.")

    progress(0.1, desc="Starting investigation")

    start = time.perf_counter()

    progress(0.2, desc="Running SentinelAI agents")

    with db_lock:
        output = run_sentinel(question)

    duration = time.perf_counter() - start

    progress(0.85, desc="Preparing investigation results")

    observations = output.get(
        "investigation", {}
    ).get("observations", [])

    tool_rows = []

    for i, obs in enumerate(observations, 1):

        tool_rows.append({
            "Step": i,
            "Tool": obs["tool"],
            "Arguments": str(obs["arguments"]),
            "Status": obs["status"]
        })

    tool_df = pd.DataFrame(
        tool_rows,
        columns=[
            "Step", "Tool", "Arguments", "Status"
        ]
    )

    successful = sum(
        obs["status"] == "success"
        for obs in observations
    )

    total = len(observations)

    success_rate = (
        successful / total * 100
        if total else 0
    )

    facts = output.get("verified_facts", {})

    metrics = f"""
### Investigation Performance

- **Status:** {output["status"]}
- **Execution time:** {duration:.2f} seconds
- **Supervisor tool calls:** {total}
- **Successful calls:** {successful}
- **Tool success rate:** {success_rate:.1f}%
- **Historical memories:** {len(output["historical_memory"])}
- **Recovered tools:** {len(output["recovered_evidence"])}
"""

    if facts:

        plan = remediation_planner(facts)

        plan_text = json.dumps(
            plan,
            indent=4
        )

    else:

        plan = {}
        plan_text = "No remediation plan available."

    session_data = {
        "incident_id": output.get("incident_id"),
        "plan": plan
    }

    progress(1.0, desc="Investigation completed")

    return (
        output["corrected_report"],
        output["verified_summary"],
        tool_df,
        metrics,
        plan_text,
        session_data,
        get_incident_history()
    )

def dashboard_recovery(session_data, decision):

    if not session_data:
        return (
            "Run an investigation first.",
            get_audit_history(),
            None
        )

    plan = session_data.get("plan", {})

    if plan.get("status") != "PENDING_APPROVAL":

        return (
            "No supported recovery plan available.",
            get_audit_history(),
            None
        )

    if decision not in ("APPROVED", "REJECTED"):
        raise gr.Error("Invalid approval decision.")

    incident_id = session_data["incident_id"]

    with db_lock:

        existing = conn.execute(
            """
            SELECT id FROM remediation_audit
            WHERE incident_id = ?
            LIMIT 1
            """,
            (incident_id,)
        ).fetchone()

        if existing:
            return (
                "This investigation already has a recorded decision.",
                get_audit_history(),
                None
            )

        environment = create_simulated_environment(plan)

        updated, execution = execute_simulated_recovery(
            plan,
            decision,
            environment
        )

        verification = verify_recovery(
            updated,
            execution
        )

        with conn:

            conn.execute(
                """
                INSERT INTO remediation_audit (
                    incident_id,
                    event_id,
                    node_id,
                    proposed_action,
                    risk,
                    decision,
                    execution_status,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    plan["event_id"],
                    plan["node"],
                    plan["proposed_action"],
                    plan["risk"],
                    decision,
                    verification,
                    datetime.now().isoformat()
                )
            )

    message = f"""
### Simulation Result

- **Event:** {plan["event_id"]}
- **Node:** {plan["node"]}
- **Decision:** {decision}
- **Execution:** {execution}
- **Verification:** {verification}

No real infrastructure was modified.
"""

    return message, get_audit_history(), None

def approve_recovery(session_data):

    return dashboard_recovery(
        session_data,
        "APPROVED"
    )

def reject_recovery(session_data):

    return dashboard_recovery(
        session_data,
        "REJECTED"
    )
analytics_figure=create_analytics()
original_dashboard_investigation=dashboard_investigation
def dashboard_investigation(
    question,
    progress=gr.Progress()
):

    progress(
        0.05,
        desc="Checking evidence relevance"
    )

    if not question or not question.strip():
        raise gr.Error("Enter an investigation question.")

    if broad_memory(question):
        report=memory_report(df_clean)
        return (report,report,pd.DataFrame(columns=["Step","Tool","Arguments","Status"]),
                "Direct BGL scan | No model calls","Recovery unavailable for grouped results.",None,get_incident_history())

    gate = relevance_gate(question)

    if not gate["supported"]:

        rejection_report = f"""
## Insufficient Evidence

SentinelAI could not identify sufficiently
relevant evidence in the available system logs.

### Relevance Assessment

- Semantic similarity: {gate["semantic_score"]}
- Acceptance threshold: {gate["threshold"]}
- Investigation status: REJECTED

### Recommended Next Steps

- Provide the relevant application logs.
- Include the specific error message.
- Provide additional incident context.

No root cause has been established.
No recovery action has been authorized.
"""

        empty_table = pd.DataFrame(
            columns=[
                "Step",
                "Tool",
                "Arguments",
                "Status"
            ]
        )

        metrics = f"""
### Investigation Performance

- **Status:** INSUFFICIENT EVIDENCE
- **Semantic similarity:** {gate["semantic_score"]}
- **Agent tool calls:** 0
- **LLM investigation:** Skipped
"""

        return (
            rejection_report,
            "No verified incident.",
            empty_table,
            metrics,
            "Recovery unavailable.",
            None,
            get_incident_history()
        )

    result = list(
        original_dashboard_investigation(
            question,
            progress=progress
        )
    )

    result[3] += f"""

### Relevance Screening

- **Semantic similarity:** {gate["semantic_score"]}
- **Threshold:** {gate["threshold"]}
- **Status:** ACCEPTED
"""

    return tuple(result)
with gr.Blocks(
    title="SentinelAI"
) as dashboard:

    session_data = gr.State(None)

    gr.Markdown("""
    # SentinelAI
    ### Incident investigation | BGL 2k | Simulation only
    Review evidence before approving any simulation.

    Qwen 1.5B · Hybrid RAG · LangGraph · Persistent Memory

    **Environment:** BGL log dataset | Simulated recovery
    """)

    with gr.Row():

        gr.Number(
            value=len(df_clean),
            label="Total System Logs",
            interactive=False
        )

        gr.Number(
            value=int(df_clean["Anomaly"].sum()),
            label="Alert Logs",
            interactive=False
        )

        gr.Number(
            value=int((df_clean["Anomaly"] == 0).sum()),
            label="Normal Logs",
            interactive=False
        )

        gr.Number(
            value=int(df_clean[
                df_clean["Anomaly"] == 1
            ]["Label"].nunique()),
            label="Alert Categories",
            interactive=False
        )

    from guided_chat import mount_chat
    mount_chat(gr, relevance_gate, run_sentinel, db_lock, df_clean)

    from log_explorer import mount_explorer
    mount_explorer(gr, df_clean)

    with gr.Tab("AI Investigation"):

        question = gr.Textbox(
            label="Describe your incident",
            placeholder="Investigate kernel memory translation errors...",
            lines=4
        )

        gr.Examples(
            examples=[
                ["Investigate kernel memory translation errors."],
                ["Investigate failed socket message prefix reads."],
                ["Investigate data storage interrupts."],
                ["Investigate application termination errors."]
            ],
            inputs=question
        )

        investigate_button = gr.Button(
            "Start AI Investigation",
            variant="primary"
        )

        with gr.Row():

            with gr.Column(scale=2):

                gr.Markdown("## Investigation report · Check the selected event before acting")

                report_output = gr.Markdown()

            with gr.Column(scale=1):

                performance_output = gr.Markdown()

        verified_output = gr.Textbox(
            label="Database-Verified Statistics",
            lines=16,
            interactive=False
        )

    with gr.Tab("Agent Activity"):

        gr.Markdown("## Agent Tool Execution History")

        agent_table = gr.Dataframe(
            interactive=False
        )

    with gr.Tab("Incident Analytics"):

        gr.Plot(
            value=analytics_figure,
            label="System Analytics"
        )

    with gr.Tab("Historical Memory"):

        memory_table = gr.Dataframe(
            value=get_incident_history(),
            interactive=False
        )

        refresh_memory = gr.Button(
            "Refresh Memory"
        )

    with gr.Tab("Recovery Center"):

        gr.Markdown("""
        ## Human Approval Required

        All recovery actions operate in simulation mode.
        """)

        recovery_output = gr.Textbox(
            label="Proposed Recovery Plan",
            lines=14,
            interactive=False
        )

        with gr.Row():

            approve_button = gr.Button(
                "Approve Simulation",
                variant="primary"
            )

            reject_button = gr.Button(
                "Reject Simulation",
                variant="stop"
            )

        recovery_status = gr.Markdown()

    with gr.Tab("Audit History"):

        audit_table = gr.Dataframe(
            value=get_audit_history(),
            interactive=False
        )

        refresh_audit = gr.Button(
            "Refresh Audit History"
        )

    investigate_button.click(
        fn=dashboard_investigation,
        inputs=question,
        outputs=[
            report_output,
            verified_output,
            agent_table,
            performance_output,
            recovery_output,
            session_data,
            memory_table
        ],
        concurrency_limit=1
    )

    approve_button.click(
        fn=approve_recovery,
        inputs=session_data,
        outputs=[
            recovery_status,
            audit_table,
            session_data
        ]
    )

    reject_button.click(
        fn=reject_recovery,
        inputs=session_data,
        outputs=[
            recovery_status,
            audit_table,
            session_data
        ]
    )

    refresh_memory.click(
        fn=get_incident_history,
        outputs=memory_table
    )

    refresh_audit.click(
        fn=get_audit_history,
        outputs=audit_table
    )
