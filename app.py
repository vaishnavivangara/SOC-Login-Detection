
"""
SOC Threat Monitor
Cybersecurity Portfolio Project

Authentication analysis, threat detection,
investigation, network visualization,
SOC training, and PDF reporting.
"""

from pathlib import Path
from io import BytesIO
import html
import math

import pandas as pd
import plotly.express as px
import streamlit as st
import streamlit.components.v1 as components

from pyvis.network import Network

from scripts.detection_engine import SuspiciousLoginDetector
from scripts.advanced_detection import AdvancedThreatDetector

from scripts.network_explorer import (
    build_authentication_graph,
    get_network_statistics,
    get_network_connections,
)

from scripts.training_lab_ui import render_training_lab
from scripts.report_generator import generate_security_report
from scripts.log_normalizer import (
    detect_column_mapping,
    normalize_logs,
)


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="SOC Threat Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

ROOT = Path(__file__).resolve().parent

ALERT_FILE = (
    ROOT / "reports" / "suspicious_login_alerts.csv"
)

MAX_EVENTS = 100_000

REQUIRED_COLUMNS = [
    "timestamp",
    "source_computer",
    "source_account",
    "destination_computer",
    "event_type",
    "outcome",
]

ALERT_COLUMNS = [
    "alert_type",
    "severity",
    "timestamp",
    "source_computer",
    "source_account",
    "destination_computer",
    "evidence_count",
    "time_window",
    "description",
]

RULE_REPEATED = "Repeated Login Failures"
RULE_SPRAYING = "Password Spraying"
RULE_SUCCESS = "Failures Followed by Success"

RULE_OPTIONS = [
    RULE_REPEATED,
    RULE_SPRAYING,
    RULE_SUCCESS,
]


# ==========================================
# DARK THEME
# ==========================================

st.markdown(
    """
    <style>
    .stApp {
        background: #080e1c;
        color: #e7edf9;
    }

    [data-testid="stSidebar"] {
        background: #0d1629;
    }

    h1, h2, h3 {
        color: #f2f6ff !important;
    }

    .block-container {
        padding-top: 2rem;
        max-width: 1450px;
    }

    .stButton button,
    .stDownloadButton button {
        border-radius: 10px;
    }

    .hero {
        padding: 28px;
        background: linear-gradient(
            110deg,
            #12284b,
            #30205a
        );
        border-radius: 18px;
        margin-bottom: 25px;
    }

    .hero h1 {
        margin: 0;
        color: white;
    }

    .hero p {
        color: #c4d3ed;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# ==========================================
# SESSION STATE
# ==========================================

DEFAULT_STATE = {
    "analysis_events": None,
    "analysis_alerts": None,
    "analysis_source": None,
    "analysis_rules": None,
    "report_pdf": None,
    "report_pdf_dataset": None,
}

for key, value in DEFAULT_STATE.items():
    if key not in st.session_state:
        st.session_state[key] = value


# ==========================================
# HELPER FUNCTIONS
# ==========================================

def metric_card(label, value, note=""):
    st.metric(label, value)
    if note:
        st.caption(note)


def style_chart(fig, height=380):
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font_color="#c4d3ed",
        height=height,
    )
    return fig


@st.cache_data
def load_existing_alerts():
    if not ALERT_FILE.exists():
        return pd.DataFrame()

    try:
        return pd.read_csv(ALERT_FILE)
    except (
        OSError,
        UnicodeError,
        pd.errors.ParserError,
        pd.errors.EmptyDataError,
    ):
        return pd.DataFrame()


# ==========================================
# SAMPLE AUTHENTICATION DATA
# ==========================================

def create_sample_data():
    events = []

    # Repeated failures
    for timestamp in [0, 20, 40, 60, 80]:
        events.append((
            timestamp,
            "PC-102",
            "admin",
            "SERVER-01",
            "LogOn",
            "Fail",
        ))

    # Password spraying
    accounts = [
        "alice",
        "bob",
        "charlie",
        "diana",
        "ethan",
    ]

    for index, account in enumerate(accounts):
        events.append((
            200 + index * 20,
            "PC-SPRAY",
            account,
            "SERVER-02",
            "LogOn",
            "Fail",
        ))

    # Failures followed by success
    for timestamp in [400, 430, 460]:
        events.append((
            timestamp,
            "PC-LOGIN",
            "finance_user",
            "SERVER-03",
            "LogOn",
            "Fail",
        ))

    events.append((
        490,
        "PC-LOGIN",
        "finance_user",
        "SERVER-03",
        "LogOn",
        "Success",
    ))

    # Normal activity
    events.append((
        600,
        "PC-NORMAL",
        "employee",
        "SERVER-04",
        "LogOn",
        "Success",
    ))

    return pd.DataFrame(
        events,
        columns=REQUIRED_COLUMNS,
    )


# ==========================================
# DATA VALIDATION
# ==========================================

def validate_events(df):
    if df.empty:
        raise ValueError("The CSV contains no events.")

    if len(df) > MAX_EVENTS:
        raise ValueError(
            f"Maximum supported events: {MAX_EVENTS:,}"
        )

    missing = [
        column
        for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            "Missing columns: " + ", ".join(missing)
        )

    df = df[REQUIRED_COLUMNS].copy()

    df["timestamp"] = pd.to_numeric(
        df["timestamp"],
        errors="coerce",
    )

    if (
        df["timestamp"].isna().any()
        or not df["timestamp"].map(math.isfinite).all()
    ):
        raise ValueError(
            "Timestamps must be finite numeric values."
        )

    for column in REQUIRED_COLUMNS[1:]:
        if df[column].isna().any():
            raise ValueError(
                f"Missing values in {column}"
            )

        df[column] = (
            df[column].astype(str).str.strip()
        )

        if df[column].eq("").any():
            raise ValueError(
                f"Empty values in {column}"
            )

    if not df["event_type"].isin(
        ["LogOn", "LogOff"]
    ).all():
        raise ValueError(
            "event_type must be LogOn or LogOff."
        )

    if not df["outcome"].isin(
        ["Fail", "Success"]
    ).all():
        raise ValueError(
            "outcome must be Fail or Success."
        )

    return df.sort_values(
        "timestamp",
        kind="stable",
    ).reset_index(drop=True)


# ==========================================
# THREAT DETECTION ENGINE
# ==========================================

def detect_threats(
    events,
    selected_rules,
    failure_threshold,
    time_window,
    alert_cooldown,
    spray_account_threshold,
    spray_window,
    success_failure_threshold,
    success_window,
):
    alerts = []

    basic_detector = SuspiciousLoginDetector(
        failure_threshold=failure_threshold,
        time_window=time_window,
        alert_cooldown=alert_cooldown,
    )

    advanced_detector = AdvancedThreatDetector(
        spray_account_threshold=spray_account_threshold,
        spray_window=spray_window,
        success_failure_threshold=success_failure_threshold,
        success_window=success_window,
        alert_cooldown=alert_cooldown,
    )

    for event in events.itertuples(index=False):

        if RULE_REPEATED in selected_rules:
            basic = basic_detector.process_event(
                timestamp=event.timestamp,
                source_computer=event.source_computer,
                source_account=event.source_account,
                destination_computer=event.destination_computer,
                event_type=event.event_type,
                outcome=event.outcome,
            )

            if basic is not None:
                alerts.append({
                    "alert_type": RULE_REPEATED,
                    "severity": "Medium",
                    "timestamp": basic["timestamp"],
                    "source_computer": basic[
                        "source_computer"
                    ],
                    "source_account": basic[
                        "source_account"
                    ],
                    "destination_computer": basic[
                        "destination_computer"
                    ],
                    "evidence_count": basic[
                        "failed_logins"
                    ],
                    "time_window": basic["time_window"],
                    "description": (
                        "Repeated failed login attempts "
                        "reached the configured threshold."
                    ),
                })

        advanced = advanced_detector.process_event(
            timestamp=event.timestamp,
            source_computer=event.source_computer,
            source_account=event.source_account,
            destination_computer=event.destination_computer,
            event_type=event.event_type,
            outcome=event.outcome,
        )

        for alert in advanced:
            if alert["alert_type"] not in selected_rules:
                continue

            alerts.append({
                "alert_type": alert["alert_type"],
                "severity": (
                    "High"
                    if alert["alert_type"] in [
                        RULE_SPRAYING,
                        RULE_SUCCESS,
                    ]
                    else "Medium"
                ),
                "timestamp": alert["timestamp"],
                "source_computer": alert[
                    "source_computer"
                ],
                "source_account": alert[
                    "source_account"
                ],
                "destination_computer": alert[
                    "destination_computer"
                ],
                "evidence_count": alert[
                    "evidence_count"
                ],
                "time_window": alert["time_window"],
                "description": alert["description"],
            })

    result = pd.DataFrame(
        alerts,
        columns=ALERT_COLUMNS,
    )

    if not result.empty:
        result = result.sort_values(
            "timestamp",
            kind="stable",
        ).reset_index(drop=True)

    return result


# ==========================================
# ALERT VISUALIZATIONS
# ==========================================

def display_alert_charts(alerts):
    if alerts.empty:
        return

    left, right = st.columns(2)

    with left:
        st.subheader("Alerts by Source Computer")

        counts = (
            alerts["source_computer"]
            .value_counts()
            .head(10)
            .reset_index()
        )

        counts.columns = [
            "Computer",
            "Alerts",
        ]

        fig = px.bar(
            counts,
            x="Computer",
            y="Alerts",
            color="Alerts",
        )

        st.plotly_chart(
            style_chart(fig),
            use_container_width=True,
        )

    with right:
        st.subheader("Threat Distribution")

        counts = (
            alerts["alert_type"]
            .value_counts()
            .reset_index()
        )

        counts.columns = [
            "Threat Type",
            "Alerts",
        ]

        fig = px.pie(
            counts,
            names="Threat Type",
            values="Alerts",
            hole=0.55,
        )

        st.plotly_chart(
            style_chart(fig),
            use_container_width=True,
        )


# ==========================================
# INVESTIGATION CENTER
# ==========================================

def get_related_events(alert, events):
    start = (
        alert["timestamp"] - alert["time_window"]
    )

    related = events[
        (events["source_computer"]
         == alert["source_computer"])
        & (events["timestamp"] >= start)
        & (events["timestamp"] <= alert["timestamp"])
    ].copy()

    if alert["alert_type"] != RULE_SPRAYING:
        related = related[
            related["source_account"]
            == alert["source_account"]
        ]

    return related.sort_values(
        "timestamp",
        kind="stable",
    )


def investigation_center():
    st.title("🔎 Investigation Center")

    events = st.session_state.analysis_events
    alerts = st.session_state.analysis_alerts

    if events is None or alerts is None:
        st.info(
            "Analyze a dataset first using Upload & Analyze."
        )
        return

    if alerts.empty:
        st.warning(
            "No security alerts are available."
        )
        return

    st.caption(
        f"Dataset: {st.session_state.analysis_source}"
    )

    c1, c2, c3 = st.columns(3)

    c1.metric("Available Alerts", len(alerts))
    c2.metric(
        "High Severity",
        int((alerts["severity"] == "High").sum()),
    )
    c3.metric(
        "Affected Sources",
        alerts["source_computer"].nunique(),
    )

    alert_index = st.selectbox(
        "Select a security alert",
        list(range(len(alerts))),
        format_func=lambda index: (
            f"Alert {index + 1} | "
            f"{alerts.iloc[index]['alert_type']} | "
            f"{alerts.iloc[index]['source_computer']}"
        ),
    )

    alert = alerts.iloc[alert_index]

    st.subheader(str(alert["alert_type"]))

    details = pd.DataFrame({
        "Field": [
            "Severity",
            "Source Computer",
            "Source Account",
            "Destination Computer",
            "Timestamp",
            "Evidence Count",
            "Detection Window",
        ],
        "Value": [
            alert["severity"],
            alert["source_computer"],
            alert["source_account"],
            alert["destination_computer"],
            alert["timestamp"],
            alert["evidence_count"],
            alert["time_window"],
        ],
    })

    st.dataframe(
        details,
        use_container_width=True,
        hide_index=True,
    )

    st.info(str(alert["description"]))

    related = get_related_events(
        alert,
        events,
    )

    st.subheader("📈 Authentication Timeline")

    if not related.empty:
        timeline = related.copy()

        timeline["Activity"] = timeline.apply(
            lambda row: (
                "Failed Login"
                if row["event_type"] == "LogOn"
                and row["outcome"] == "Fail"
                else (
                    "Successful Login"
                    if row["event_type"] == "LogOn"
                    and row["outcome"] == "Success"
                    else "Other Event"
                )
            ),
            axis=1,
        )

        timeline["Event Order"] = range(
            1,
            len(timeline) + 1,
        )

        fig = px.scatter(
            timeline,
            x="timestamp",
            y="Event Order",
            color="Activity",
            hover_data=[
                "source_computer",
                "source_account",
                "destination_computer",
                "outcome",
            ],
            color_discrete_map={
                "Failed Login": "#fb7185",
                "Successful Login": "#2dd4bf",
                "Other Event": "#60a5fa",
            },
        )

        fig.update_traces(
            marker=dict(size=13)
        )

        st.plotly_chart(
            style_chart(fig),
            use_container_width=True,
        )

    st.subheader("Related Event Evidence")

    st.dataframe(
        related,
        use_container_width=True,
        hide_index=True,
    )

    st.caption(
        "Related events provide investigation context; "
        "they may not exactly match the detector's "
        "internal evidence."
    )

    st.subheader("📝 Investigation Notes")

    case_id = (
        f"{st.session_state.analysis_source}:"
        f"{alert_index}:"
        f"{alert['timestamp']}"
    )

    notes = st.text_area(
        "Analyst Notes",
        height=150,
        key=f"note_{case_id}",
        placeholder=(
            "Observation, assessment, recommended "
            "actions, and investigation status."
        ),
    )

    status = st.selectbox(
        "Investigation Status",
        [
            "Open",
            "Investigating",
            "Needs Escalation",
            "Closed - Benign",
            "Closed - Confirmed Incident",
        ],
        key=f"status_{case_id}",
    )

    report = "\n".join([
        "SOC THREAT MONITOR",
        "INVESTIGATION SUMMARY",
        "=" * 45,
        f"Dataset: {st.session_state.analysis_source}",
        f"Alert: {alert['alert_type']}",
        f"Severity: {alert['severity']}",
        f"Source: {alert['source_computer']}",
        f"Account: {alert['source_account']}",
        f"Destination: {alert['destination_computer']}",
        f"Timestamp: {alert['timestamp']}",
        f"Status: {status}",
        "",
        "DESCRIPTION",
        str(alert["description"]),
        "",
        "ANALYST NOTES",
        notes or "No notes entered.",
        "",
        "RELATED EVENTS",
        related.to_csv(index=False),
        "",
        "Educational analysis; compromise is not confirmed.",
    ])

    st.download_button(
        "⬇️ Download Investigation Summary",
        data=report.encode("utf-8"),
        file_name=(
            f"investigation_alert_{alert_index + 1}.txt"
        ),
        mime="text/plain",
    )

    st.caption(
        "Notes and status are stored in this "
        "Streamlit session, not in a database."
    )


# ==========================================
# NETWORK EXPLORER
# ==========================================

def network_explorer():
    st.title("🌐 Network Explorer")

    st.write(
        "Explore relationships between source computers, "
        "user accounts, and destination computers."
    )

    events = st.session_state.analysis_events

    if events is None:
        st.info(
            "Analyze sample data or upload a CSV first."
        )
        return

    sources = sorted(
        events["source_computer"].unique().tolist()
    )

    selected_sources = st.multiselect(
        "Filter by Source Computer",
        sources,
        default=sources[:20],
    )

    selected_outcomes = st.multiselect(
        "Authentication Outcomes",
        ["Fail", "Success"],
        default=["Fail", "Success"],
    )

    filtered = events[
        (events["event_type"] == "LogOn")
        & events["source_computer"].isin(
            selected_sources
        )
        & events["outcome"].isin(
            selected_outcomes
        )
    ].copy()

    if filtered.empty:
        st.warning(
            "No authentication events match these filters."
        )
        return

    if len(filtered) > 2000:
        st.warning(
            "Showing the first 2,000 matching events "
            "to keep the visualization responsive."
        )
        filtered = filtered.head(2000)

    graph = build_authentication_graph(filtered)

    stats = get_network_statistics(graph)

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Network Nodes",
        stats["total_nodes"],
    )
    c2.metric(
        "Connections",
        stats["total_connections"],
    )
    c3.metric(
        "Source Computers",
        stats["source_computers"],
    )
    c4.metric(
        "User Accounts",
        stats["user_accounts"],
    )

    st.markdown(
        "🔵 Source Computer · "
        "🟣 User Account · "
        "🟢 Destination Computer"
    )

    net = Network(
        height="600px",
        width="100%",
        directed=True,
        bgcolor="#0b1427",
        font_color="#e7edf9",
        cdn_resources="in_line",
    )

    node_colors = {
        "Source Computer": "#3b82f6",
        "User Account": "#a78bfa",
        "Destination Computer": "#22c55e",
    }

    for node_id, data in graph.nodes(data=True):
        node_type = data.get(
            "node_type",
            "Other",
        )

        label = str(
            data.get("label", node_id)
        )

        net.add_node(
            node_id,
            label=label[:28],
            title=(
                f"{html.escape(str(node_type))}: "
                f"{html.escape(label)}"
            ),
            color=node_colors.get(
                node_type,
                "#94a3b8",
            ),
        )

    for source, destination, data in graph.edges(
        data=True
    ):
        failed = int(
            data.get("failed_events", 0)
        )

        successful = int(
            data.get("success_events", 0)
        )

        net.add_edge(
            source,
            destination,
            color=(
                "#fb7185"
                if failed > 0
                else "#34d399"
            ),
            title=(
                f"Failed: {failed} | "
                f"Successful: {successful}"
            ),
        )

    net.barnes_hut()

    components.html(
        net.generate_html(),
        height=620,
        scrolling=False,
    )

    st.caption(
        "Red connections include failed logins. "
        "Green connections contain only successful logins. "
        "This graph represents authentication relationships, "
        "not captured network packets."
    )

    st.subheader("Network Connections")

    connections = get_network_connections(graph)

    st.dataframe(
        connections,
        use_container_width=True,
        hide_index=True,
    )


# ==========================================
# REPORTS PAGE
# ==========================================

def reports_page():
    st.title("📄 Security Reports")

    st.write(
        "Generate professional PDF reports from "
        "your authentication analysis."
    )

    events = st.session_state.analysis_events
    alerts = st.session_state.analysis_alerts

    if events is None or alerts is None:
        st.info(
            "No analysis available. Open Upload & Analyze "
            "and analyze the sample data or an authorized CSV."
        )
        return

    dataset_name = str(
        st.session_state.analysis_source
        or "Unknown dataset"
    )

    st.caption(f"Dataset: {dataset_name}")

    logons = events[
        events["event_type"] == "LogOn"
    ]

    failed = int(
        (logons["outcome"] == "Fail").sum()
    )

    successful = int(
        (logons["outcome"] == "Success").sum()
    )

    high_severity = int(
        (alerts["severity"] == "High").sum()
    )

    # --------------------------------------
    # REPORT METRICS
    # --------------------------------------

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Events Analyzed",
        f"{len(events):,}",
    )

    c2.metric(
        "Failed Logins",
        f"{failed:,}",
    )

    c3.metric(
        "Security Alerts",
        f"{len(alerts):,}",
    )

    c4.metric(
        "High Severity",
        f"{high_severity:,}",
    )

    st.divider()

    # --------------------------------------
    # AUTHENTICATION SUMMARY
    # --------------------------------------

    st.subheader("Authentication Summary")

    summary = pd.DataFrame({
        "Metric": [
            "Total Events",
            "Failed Logins",
            "Successful Logins",
            "Unique Source Computers",
            "Unique Source Accounts",
            "Security Alerts",
            "High Severity Alerts",
        ],
        "Count": [
            len(events),
            failed,
            successful,
            events["source_computer"].nunique(),
            events["source_account"].nunique(),
            len(alerts),
            high_severity,
        ],
    })

    st.dataframe(
        summary,
        use_container_width=True,
        hide_index=True,
    )

    # --------------------------------------
    # THREAT CLASSIFICATION
    # --------------------------------------

    st.subheader("Threat Classification")

    if alerts.empty:
        st.info(
            "No security alerts were generated."
        )
    else:
        breakdown = (
            alerts.groupby(
                ["alert_type", "severity"]
            )
            .size()
            .reset_index(name="Count")
        )

        st.dataframe(
            breakdown,
            use_container_width=True,
            hide_index=True,
        )

        display_alert_charts(alerts)

        st.subheader("Detected Alerts")

        st.dataframe(
            alerts,
            use_container_width=True,
            hide_index=True,
        )

        st.download_button(
            "⬇️ Download Alerts CSV",
            data=alerts.to_csv(
                index=False
            ).encode("utf-8"),
            file_name="soc_threat_alerts.csv",
            mime="text/csv",
        )

    st.divider()

    # --------------------------------------
    # PDF REPORT GENERATION
    # --------------------------------------

    st.subheader("Generate Security Analysis PDF")

    st.write(
        "The report includes an executive summary, "
        "authentication statistics, threat classifications, "
        "severity breakdowns, detected alerts, "
        "and recommended analyst actions."
    )

    if st.button(
        "📄 Generate PDF Report",
        type="primary",
        use_container_width=True,
    ):
        try:
            pdf_bytes = generate_security_report(
                events,
                alerts,
                dataset_name,
            )

            st.session_state.report_pdf = pdf_bytes
            st.session_state.report_pdf_dataset = (
                dataset_name
            )

            st.success(
                "PDF report generated successfully!"
            )

        except Exception as error:
            st.error(
                f"Unable to generate PDF: {error}"
            )

    if (
        st.session_state.report_pdf is not None
        and st.session_state.report_pdf_dataset
        == dataset_name
    ):
        st.download_button(
            "⬇️ Download Security Analysis PDF",
            data=st.session_state.report_pdf,
            file_name=(
                "soc_security_analysis_report.pdf"
            ),
            mime="application/pdf",
            use_container_width=True,
        )

    st.caption(
        "Educational security analysis. "
        "Alerts do not independently confirm compromise. "
        "The PDF does not include investigation notes."
    )


# ==========================================
# SIDEBAR NAVIGATION
# ==========================================

st.sidebar.markdown(
    "## 🛡️ SOC THREAT MONITOR"
)

st.sidebar.caption(
    "AUTHENTICATION SECURITY PLATFORM"
)

st.sidebar.divider()

page = st.sidebar.radio(
    "WORKSPACE",
    [
        "📊 Dashboard",
        "📤 Upload & Analyze",
        "⚙️ Detection Rules",
        "🔎 Investigation Center",
        "🌐 Network Explorer",
        "🎓 SOC Training Lab",
        "📄 Reports",
    ],
)

st.sidebar.divider()

st.sidebar.caption(
    "Built with Python · Streamlit"
)

st.sidebar.caption(
    "Cybersecurity Portfolio Project"
)


# ==========================================
# DASHBOARD PAGE
# ==========================================

if page == "📊 Dashboard":

    st.markdown(
        """
        <div class="hero">
            <h1>🛡️ Security Operations Dashboard</h1>
            <p>
                Authentication threat detection,
                monitoring, and investigation.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    alerts = load_existing_alerts()

    st.subheader("Original LANL Analysis")

    st.caption(
        "First 1,000,000 LANL authentication records"
    )

    sources = (
        alerts["source_computer"].nunique()
        if "source_computer" in alerts.columns
        else 0
    )

    accounts = (
        alerts["source_account"].nunique()
        if "source_account" in alerts.columns
        else 0
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Events Analyzed",
        "1,000,000",
    )

    c2.metric(
        "Security Alerts",
        len(alerts),
    )

    c3.metric(
        "Source Computers",
        sources,
    )

    c4.metric(
        "Accounts Flagged",
        accounts,
    )

    if not alerts.empty:
        st.divider()

        st.subheader("Existing LANL Alerts")

        st.dataframe(
            alerts,
            use_container_width=True,
            hide_index=True,
        )

        st.download_button(
            "⬇️ Download LANL Alerts",
            data=alerts.to_csv(index=False),
            file_name="lanl_security_alerts.csv",
            mime="text/csv",
        )

    else:
        st.warning(
            "Original LANL alert CSV not found."
        )


# ==========================================
# UPLOAD & ANALYZE PAGE
# ==========================================

elif page == "📤 Upload & Analyze":

    st.title("📤 Upload & Analyze")

    st.write(
        "Analyze authentication events using "
        "three security detection rules."
    )

    st.warning(
        "Only upload logs you are authorized "
        "to analyze. Avoid confidential data."
    )

    tab1, tab2 = st.tabs([
        "📁 Upload CSV",
        "🧪 Try Sample Data",
    ])

    uploaded_normalized = None

    with tab1:
        uploaded_file = st.file_uploader(
            "Choose an authentication CSV",
            type=["csv"],
            help="Maximum 10 MB and 100,000 events.",
        )

        st.caption(
            "Column names can vary. Review the "
            "suggested mappings before analysis."
        )

        if uploaded_file is not None:
            try:
                file_bytes = uploaded_file.getvalue()

                if len(file_bytes) > 10 * 1024 * 1024:
                    raise ValueError(
                        "File exceeds the 10 MB limit."
                    )

                uploaded_raw = pd.read_csv(
                    BytesIO(file_bytes),
                    nrows=MAX_EVENTS + 1,
                    low_memory=False,
                )

                if uploaded_raw.empty:
                    raise ValueError(
                        "The uploaded CSV is empty."
                    )

                if len(uploaded_raw) > MAX_EVENTS:
                    raise ValueError(
                        "Maximum supported events: "
                        f"{MAX_EVENTS:,}"
                    )

                if not uploaded_raw.columns.is_unique:
                    raise ValueError(
                        "Duplicate CSV columns detected."
                    )

                st.subheader("1. Uploaded Data Preview")

                st.dataframe(
                    uploaded_raw.head(10),
                    use_container_width=True,
                    hide_index=True,
                )

                st.caption(
                    f"{len(uploaded_raw):,} events loaded."
                )

                st.subheader("2. Column Mapping")

                suggested = detect_column_mapping(
                    uploaded_raw.columns
                )

                choices = [
                    "-- Select a column --"
                ] + list(uploaded_raw.columns)

                import hashlib

                upload_id = hashlib.sha256(
                    file_bytes
                ).hexdigest()[:16]

                mapping = {}

                for required in REQUIRED_COLUMNS:
                    suggestion = suggested.get(required)

                    default_index = (
                        choices.index(suggestion)
                        if suggestion in choices
                        else 0
                    )

                    selected = st.selectbox(
                        required,
                        choices,
                        index=default_index,
                        key=f"map_{upload_id}_{required}",
                    )

                    if selected != choices[0]:
                        mapping[required] = selected

                missing = [
                    column
                    for column in REQUIRED_COLUMNS
                    if column not in mapping
                ]

                if missing:
                    st.info(
                        "Select a column for: "
                        + ", ".join(missing)
                    )

                elif len(set(mapping.values())) != len(
                    REQUIRED_COLUMNS
                ):
                    st.error(
                        "Each field must use a "
                        "different source column."
                    )

                else:
                    st.subheader(
                        "3. Normalized Data Preview"
                    )

                    try:
                        uploaded_normalized = (
                            validate_events(
                                normalize_logs(
                                    uploaded_raw,
                                    mapping,
                                )
                            )
                        )

                        st.dataframe(
                            uploaded_normalized.head(10),
                            use_container_width=True,
                            hide_index=True,
                        )

                        st.success(
                            "CSV is ready for analysis!"
                        )

                    except (
                        ValueError,
                        TypeError,
                        OverflowError,
                    ) as error:
                        st.error(
                            f"Normalization failed: {error}"
                        )

            except (
                ValueError,
                UnicodeError,
                pd.errors.ParserError,
                pd.errors.EmptyDataError,
            ) as error:
                st.error(
                    f"Unable to read CSV: {error}"
                )

    with tab2:
        sample = create_sample_data()

        st.dataframe(
            sample,
            use_container_width=True,
            hide_index=True,
        )

        st.download_button(
            "⬇️ Download Sample CSV",
            data=sample.to_csv(index=False),
            file_name="sample_authentication_logs.csv",
            mime="text/csv",
        )

    st.divider()

    st.subheader("🛡️ Threat Detection Rules")

    selected_rules = st.multiselect(
        "Select detection rules",
        RULE_OPTIONS,
        default=RULE_OPTIONS,
    )

    with st.expander(
        "⚙️ Configure Detection Thresholds",
        expanded=True,
    ):

        st.markdown("#### Repeated Login Failures")

        c1, c2 = st.columns(2)

        with c1:
            failure_threshold = st.slider(
                "Failure Threshold",
                2, 20, 5,
            )

        with c2:
            time_window = st.slider(
                "Failure Window (seconds)",
                30, 1800, 300, step=30,
            )

        st.markdown("#### Password Spraying")

        c1, c2 = st.columns(2)

        with c1:
            spray_threshold = st.slider(
                "Distinct Accounts Threshold",
                2, 20, 5,
            )

        with c2:
            spray_window = st.slider(
                "Spraying Window (seconds)",
                60, 3600, 600, step=60,
            )

        st.markdown(
            "#### Failures Followed by Success"
        )

        c1, c2 = st.columns(2)

        with c1:
            success_threshold = st.slider(
                "Failures Before Success",
                1, 20, 3,
            )

        with c2:
            success_window = st.slider(
                "Success Window (seconds)",
                30, 1800, 300, step=30,
            )

        cooldown = st.slider(
            "Alert Cooldown (seconds)",
            0, 1800, 300, step=30,
        )

    c1, c2 = st.columns(2)

    with c1:
        analyze_upload = st.button(
            "🔍 Analyze Uploaded CSV",
            type="primary",
            use_container_width=True,
            disabled=(
                uploaded_normalized is None
                or not selected_rules
            ),
        )

    with c2:
        analyze_sample = st.button(
            "🧪 Analyze Sample Data",
            use_container_width=True,
            disabled=not selected_rules,
        )

    if analyze_upload or analyze_sample:

        try:
            if analyze_sample:
                raw_df = create_sample_data()
                source_name = "Synthetic Sample Data"

            else:
                raw_df = uploaded_normalized.copy()
                source_name = uploaded_file.name

            events = validate_events(raw_df)

            detected_alerts = detect_threats(
                events=events,
                selected_rules=selected_rules,
                failure_threshold=failure_threshold,
                time_window=time_window,
                alert_cooldown=cooldown,
                spray_account_threshold=spray_threshold,
                spray_window=spray_window,
                success_failure_threshold=success_threshold,
                success_window=success_window,
            )

            st.session_state.analysis_events = events
            st.session_state.analysis_alerts = (
                detected_alerts
            )
            st.session_state.analysis_source = (
                source_name
            )
            st.session_state.analysis_rules = (
                selected_rules.copy()
            )

            st.session_state.report_pdf = None
            st.session_state.report_pdf_dataset = None

            st.success(
                "Analysis complete!"
            )

        except (
            ValueError,
            UnicodeError,
            pd.errors.ParserError,
            pd.errors.EmptyDataError,
        ) as error:
            st.error(
                f"Unable to analyze dataset: {error}"
            )

    events = st.session_state.analysis_events
    alerts = st.session_state.analysis_alerts

    if events is not None and alerts is not None:

        st.divider()

        st.subheader("📊 Analysis Results")

        st.caption(
            f"Dataset: {st.session_state.analysis_source}"
        )

        failed = int((
            (events["event_type"] == "LogOn")
            & (events["outcome"] == "Fail")
        ).sum())

        successful = int((
            (events["event_type"] == "LogOn")
            & (events["outcome"] == "Success")
        ).sum())

        c1, c2, c3, c4 = st.columns(4)

        c1.metric(
            "Total Events",
            len(events),
        )

        c2.metric(
            "Failed Logins",
            failed,
        )

        c3.metric(
            "Successful Logins",
            successful,
        )

        c4.metric(
            "Security Alerts",
            len(alerts),
        )

        if alerts.empty:
            st.info(
                "No alerts generated. "
                "This does not guarantee safety."
            )

        else:
            st.warning(
                f"{len(alerts)} security alerts generated."
            )

            display_alert_charts(alerts)

            st.subheader("🚨 Security Alerts")

            st.dataframe(
                alerts,
                use_container_width=True,
                hide_index=True,
            )

            st.download_button(
                "⬇️ Download Security Alerts",
                data=alerts.to_csv(index=False),
                file_name="soc_threat_alerts.csv",
                mime="text/csv",
            )

        with st.expander(
            "📋 View Processed Authentication Events"
        ):
            st.dataframe(
                events,
                use_container_width=True,
                hide_index=True,
            )


# ==========================================
# DETECTION RULES PAGE
# ==========================================

elif page == "⚙️ Detection Rules":

    st.title("⚙️ Detection Rules")

    explanations = [
        (
            RULE_REPEATED,
            "Multiple failed login attempts against "
            "the same account from one source computer.",
        ),
        (
            RULE_SPRAYING,
            "One source computer attempts failed "
            "logins across several distinct accounts.",
        ),
        (
            RULE_SUCCESS,
            "Multiple failed logins followed by "
            "a successful authentication.",
        ),
    ]

    for rule, explanation in explanations:
        with st.expander(rule):
            st.write(explanation)

    st.info(
        "Configure thresholds on Upload & Analyze."
    )


# ==========================================
# INVESTIGATION CENTER PAGE
# ==========================================

elif page == "🔎 Investigation Center":

    investigation_center()


# ==========================================
# NETWORK EXPLORER PAGE
# ==========================================

elif page == "🌐 Network Explorer":

    network_explorer()


# ==========================================
# SOC TRAINING LAB PAGE
# ==========================================

elif page == "🎓 SOC Training Lab":

    render_training_lab()


# ==========================================
# SECURITY REPORTS PAGE
# ==========================================

elif page == "📄 Reports":

    reports_page()


# ==========================================
# FOOTER
# ==========================================

st.divider()

st.caption(
    "SOC Threat Monitor · Authentication Threat Detection "
    "· Educational analysis — alerts require investigation."
)
