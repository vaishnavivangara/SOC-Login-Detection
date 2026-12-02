
"""
SOC Threat Monitor — Interactive SOC Training Lab UI

Displays fictional incident scenarios, authentication
evidence, analyst decisions, and investigation feedback.
"""

import pandas as pd
import streamlit as st

from scripts.training_lab import (
    get_scenarios,
    get_scenario,
    evaluate_investigation,
)


def render_training_lab():
    """Render the interactive SOC analyst simulation."""

    st.title("🎓 SOC Analyst Training Lab")

    st.write(
        "Practice investigating simulated security incidents "
        "as a Tier 1 SOC Analyst. Review evidence, classify "
        "activity, recommend a response, and document your findings."
    )

    st.info(
        "Training environment: All scenarios are fictional. "
        "Your decisions do not affect real accounts or systems."
    )

    scenarios = get_scenarios()

    scenario_options = {
        scenario["id"]: (
            f"{scenario['id']} — {scenario['title']}"
        )
        for scenario in scenarios
    }

    selected_id = st.selectbox(
        "Select an incident to investigate",
        options=list(scenario_options),
        format_func=lambda scenario_id: scenario_options[scenario_id],
        key="training_scenario",
    )

    scenario = get_scenario(selected_id)

    if scenario is None:
        st.error("Unable to load the selected scenario.")
        return

    st.divider()

    st.subheader("🚨 Incoming Security Alert")

    col1, col2, col3 = st.columns(3)

    col1.metric("Case ID", scenario["id"])
    col2.metric("Alert Severity", scenario["severity"])
    col3.metric("Evidence Events", len(scenario["events"]))

    st.markdown(f"### {scenario['title']}")
    st.write(scenario["description"])

    st.subheader("📋 Initial Investigation Context")
    st.write(scenario["context"])

    st.divider()

    st.subheader("🔍 Authentication Evidence")

    evidence = pd.DataFrame(scenario["events"])

    st.dataframe(
        evidence,
        use_container_width=True,
        hide_index=True,
    )

    failed = int((evidence["outcome"] == "Fail").sum())
    successful = int(
        (evidence["outcome"] == "Success").sum()
    )
    affected_accounts = evidence["account"].nunique()

    col1, col2, col3 = st.columns(3)

    col1.metric("Failed Logins", failed)
    col2.metric("Successful Logins", successful)
    col3.metric("Affected Accounts", affected_accounts)

    st.caption(
        "Review the source computer, affected accounts, "
        "destination, event order, and authentication outcomes."
    )

    st.divider()

    st.subheader("🧠 Analyst Assessment")

    st.write(
        "Based on the available evidence, choose your "
        "assessment and recommended response."
    )

    answers = {}

    for question_id, question in scenario["questions"].items():
        answers[question_id] = st.radio(
            question["prompt"],
            options=question["options"],
            index=None,
            key=f"training_{selected_id}_{question_id}",
        )

    st.subheader("📝 Investigation Notes")

    notes = st.text_area(
        "Document your findings",
        placeholder=(
            "Describe the observed behavior, relevant evidence, "
            "potential risk, and recommended next steps."
        ),
        height=160,
        key=f"training_notes_{selected_id}",
    )

    submitted = st.button(
        "Submit Investigation",
        type="primary",
        use_container_width=True,
        key=f"submit_training_{selected_id}",
    )

    result_key = f"training_result_{selected_id}"

    if submitted:
        if any(answer is None for answer in answers.values()):
            st.warning(
                "Complete both assessment questions "
                "before submitting your investigation."
            )
        elif not notes.strip():
            st.warning(
                "Enter your analyst investigation notes "
                "before submitting."
            )
        else:
            result = evaluate_investigation(
                selected_id,
                answers,
            )

            st.session_state[result_key] = {
                "evaluation": result,
                "answers": answers.copy(),
                "notes": notes,
            }

    saved_result = st.session_state.get(result_key)

    if saved_result is None:
        return

    # Clear previous feedback if the analyst has changed
    # their answers or notes since the last submission.
    if (
        saved_result["answers"] != answers
        or saved_result["notes"] != notes
    ):
        st.info(
            "Your investigation has changed. "
            "Submit again to update the feedback."
        )
        return

    evaluation = saved_result["evaluation"]

    st.divider()

    st.subheader("📊 Investigation Feedback")

    st.metric(
        "Decision Accuracy",
        f"{evaluation['score']}%",
    )

    st.caption(
        "This score measures the two decision questions "
        "in this training scenario. Analyst notes are "
        "required but are not automatically graded."
    )

    for item in evaluation["results"]:
        if item["is_correct"]:
            st.success(
                f"Correct assessment: {item['question']}"
            )
        else:
            st.warning(
                f"Review your decision: {item['question']}"
            )

        st.write(f"**Your answer:** {item['selected']}")
        st.write(
            f"**Recommended answer:** {item['correct']}"
        )
        st.write(item["explanation"])

    st.divider()

    st.subheader("📄 Investigation Report")

    report_lines = [
        "SOC THREAT MONITOR",
        "SOC ANALYST TRAINING LAB",
        "SIMULATED INCIDENT REPORT",
        "=" * 48,
        "",
        f"Case ID: {scenario['id']}",
        f"Incident: {scenario['title']}",
        f"Severity: {scenario['severity']}",
        f"Alert Type: {scenario['alert_type']}",
        "",
        "INCIDENT DESCRIPTION",
        "-" * 48,
        scenario["description"],
        "",
        "INVESTIGATION CONTEXT",
        "-" * 48,
        scenario["context"],
        "",
        "AUTHENTICATION EVIDENCE",
        "-" * 48,
        evidence.to_csv(index=False),
        "",
        "ANALYST DECISIONS",
        "-" * 48,
    ]

    for item in evaluation["results"]:
        report_lines.extend([
            f"Question: {item['question']}",
            f"Analyst Decision: {item['selected']}",
            f"Recommended Decision: {item['correct']}",
            f"Correct: {'Yes' if item['is_correct'] else 'No'}",
            f"Explanation: {item['explanation']}",
            "",
        ])

    report_lines.extend([
        "ANALYST NOTES",
        "-" * 48,
        notes,
        "",
        "TRAINING ASSESSMENT",
        "-" * 48,
        f"Decision Accuracy: {evaluation['score']}%",
        f"Correct Decisions: {evaluation['correct']}",
        f"Total Decisions: {evaluation['total']}",
        "",
        "DISCLAIMER",
        "This report describes a fictional training scenario.",
        "It does not document a real security incident.",
        "The score is not a professional certification.",
    ])

    report_text = "\n".join(report_lines)

    st.download_button(
        "⬇️ Download Training Investigation Report",
        data=report_text.encode("utf-8"),
        file_name=f"{selected_id}_training_report.txt",
        mime="text/plain",
        use_container_width=True,
        key=f"download_training_{selected_id}",
    )
