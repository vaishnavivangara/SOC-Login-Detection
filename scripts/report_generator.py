
"""
SOC Threat Monitor - PDF Report Generator

Generates a security analysis report from authentication
events and detected security alerts.
"""

from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

import pandas as pd

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
)


def generate_security_report(events, alerts, dataset_name):
    """
    Generate a PDF security analysis report.

    Parameters:
        events: DataFrame containing authentication events.
        alerts: DataFrame containing detected security alerts.
        dataset_name: Name of the analyzed dataset.

    Returns:
        bytes: Complete PDF document.
    """

    if not isinstance(events, pd.DataFrame):
        raise ValueError("Events must be a pandas DataFrame.")

    if not isinstance(alerts, pd.DataFrame):
        raise ValueError("Alerts must be a pandas DataFrame.")

    required_event_columns = {
        "event_type",
        "outcome",
        "source_computer",
        "source_account",
    }

    required_alert_columns = {
        "alert_type",
        "severity",
        "source_computer",
    }

    if not required_event_columns.issubset(events.columns):
        raise ValueError("Missing required authentication columns.")

    if not required_alert_columns.issubset(alerts.columns):
        raise ValueError("Missing required alert columns.")

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=(8.5 * inch, 11 * inch),
        rightMargin=45,
        leftMargin=45,
        topMargin=50,
        bottomMargin=50,
        title="SOC Threat Monitor - Security Analysis Report",
        author="SOC Threat Monitor",
    )

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="SOC_Title",
            parent=styles["Title"],
            fontSize=20,
            leading=25,
            textColor=colors.HexColor("#17365D"),
            alignment=TA_CENTER,
            spaceAfter=14,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SOC_Section",
            parent=styles["Heading2"],
            fontSize=12,
            leading=16,
            textColor=colors.HexColor("#17365D"),
            spaceBefore=16,
            spaceAfter=9,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SOC_Body",
            parent=styles["BodyText"],
            fontSize=9,
            leading=14,
            spaceAfter=7,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SOC_Cell",
            parent=styles["BodyText"],
            fontSize=8,
            leading=11,
        )
    )

    story = []

    def paragraph(text, style="SOC_Body"):
        return Paragraph(
            escape(str(text)),
            styles[style],
        )

    def section(title):
        story.append(paragraph(title, "SOC_Section"))

    def add_table(headers, rows, widths=None):
        data = [
            [paragraph(item, "SOC_Cell") for item in headers]
        ]

        for row in rows:
            data.append([
                paragraph(item, "SOC_Cell")
                for item in row
            ])

        table = Table(
            data,
            colWidths=widths,
            repeatRows=1,
            hAlign="LEFT",
        )

        table.setStyle(
            TableStyle([
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor("#17365D"),
                ),
                (
                    "TEXTCOLOR",
                    (0, 0),
                    (-1, 0),
                    colors.white,
                ),
                (
                    "ROWBACKGROUNDS",
                    (0, 1),
                    (-1, -1),
                    [
                        colors.white,
                        colors.HexColor("#EDF3FA"),
                    ],
                ),
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.3,
                    colors.HexColor("#C7D3E0"),
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "TOP",
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    8,
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    8,
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    7,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    7,
                ),
            ])
        )

        # Header text needs to be white.
        for cell in data[0]:
            cell.style.textColor = colors.white

        story.append(table)
        story.append(Spacer(1, 12))

    # ---------------------------------------------
    # REPORT HEADER
    # ---------------------------------------------

    story.append(
        paragraph(
            "SOC THREAT MONITOR",
            "SOC_Title",
        )
    )

    story.append(
        paragraph(
            "Security Operations Analysis Report",
            "SOC_Section",
        )
    )

    generated_at = datetime.now(
        timezone.utc
    ).strftime("%Y-%m-%d %H:%M UTC")

    story.append(
        paragraph(f"Generated: {generated_at}")
    )

    story.append(
        paragraph(f"Dataset: {dataset_name}")
    )

    story.append(
        paragraph(
            "Classification: Educational Security Analysis"
        )
    )

    story.append(Spacer(1, 12))

    # ---------------------------------------------
    # EXECUTIVE SUMMARY
    # ---------------------------------------------

    section("1. Executive Summary")

    logons = events[
        events["event_type"] == "LogOn"
    ]

    failed = int(
        (logons["outcome"] == "Fail").sum()
    )

    successful = int(
        (logons["outcome"] == "Success").sum()
    )

    total_events = len(events)
    total_alerts = len(alerts)

    high_severity = int(
        (alerts["severity"] == "High").sum()
    )

    unique_sources = (
        events["source_computer"].nunique()
    )

    unique_accounts = (
        events["source_account"].nunique()
    )

    summary = (
        f"The SOC Threat Monitor analyzed {total_events:,} "
        f"authentication events from {dataset_name}. "
        f"The analysis identified {failed:,} failed "
        f"logins and {successful:,} successful logins. "
        f"The configured detection rules generated "
        f"{total_alerts:,} security alerts, including "
        f"{high_severity:,} high-severity alerts. "
        "These findings require analyst review and "
        "do not independently confirm malicious activity."
    )

    story.append(paragraph(summary))

    # ---------------------------------------------
    # AUTHENTICATION STATISTICS
    # ---------------------------------------------

    section("2. Authentication Statistics")

    add_table(
        ["Metric", "Value"],
        [
            ["Total Events", f"{total_events:,}"],
            ["Failed Logins", f"{failed:,}"],
            ["Successful Logins", f"{successful:,}"],
            ["Unique Source Computers", str(unique_sources)],
            ["Unique Source Accounts", str(unique_accounts)],
            ["Security Alerts", str(total_alerts)],
            ["High-Severity Alerts", str(high_severity)],
        ],
        widths=[300, 180],
    )

    # ---------------------------------------------
    # THREAT DISTRIBUTION
    # ---------------------------------------------

    section("3. Threat Classification")

    if alerts.empty:
        story.append(
            paragraph(
                "No alerts were generated by the "
                "configured detection rules. "
                "This does not guarantee that the "
                "analyzed environment is secure."
            )
        )
    else:
        threat_counts = (
            alerts["alert_type"]
            .value_counts()
        )

        threat_rows = [
            [str(threat), str(count)]
            for threat, count in threat_counts.items()
        ]

        add_table(
            ["Threat Type", "Alert Count"],
            threat_rows,
            widths=[340, 140],
        )

    # ---------------------------------------------
    # SEVERITY BREAKDOWN
    # ---------------------------------------------

    section("4. Alert Severity Breakdown")

    if alerts.empty:
        story.append(
            paragraph("No alert severities to report.")
        )
    else:
        severity_counts = (
            alerts["severity"]
            .value_counts()
        )

        severity_rows = [
            [str(level), str(count)]
            for level, count in severity_counts.items()
        ]

        add_table(
            ["Severity", "Alert Count"],
            severity_rows,
            widths=[300, 180],
        )

    # ---------------------------------------------
    # ALERT DETAILS
    # ---------------------------------------------

    section("5. Detected Security Alerts")

    if alerts.empty:
        story.append(
            paragraph("No security alerts available.")
        )
    else:
        for index, (_, alert) in enumerate(
            alerts.head(25).iterrows(),
            start=1,
        ):
            details = [
                paragraph(
                    f"Alert {index}: "
                    f"{alert['alert_type']}",
                    "SOC_Section",
                ),
                paragraph(
                    f"Severity: {alert['severity']}"
                ),
                paragraph(
                    "Source Computer: "
                    f"{alert['source_computer']}"
                ),
            ]

            if "source_account" in alert.index:
                details.append(
                    paragraph(
                        "Source Account: "
                        f"{alert['source_account']}"
                    )
                )

            if "destination_computer" in alert.index:
                details.append(
                    paragraph(
                        "Destination Computer: "
                        f"{alert['destination_computer']}"
                    )
                )

            if "timestamp" in alert.index:
                details.append(
                    paragraph(
                        f"Timestamp: {alert['timestamp']}"
                    )
                )

            if "description" in alert.index:
                details.append(
                    paragraph(
                        f"Finding: {alert['description']}"
                    )
                )

            story.append(KeepTogether(details))

        if len(alerts) > 25:
            story.append(
                paragraph(
                    f"Only the first 25 of {len(alerts)} "
                    "alerts are listed in this report. "
                    "Export the complete alert CSV "
                    "for full details."
                )
            )

    # ---------------------------------------------
    # RECOMMENDATIONS
    # ---------------------------------------------

    section("6. Recommended Analyst Actions")

    recommendations = [
        (
            "Review high-severity alerts first and "
            "validate the associated authentication activity."
        ),
        (
            "Investigate source computers and affected "
            "accounts for additional suspicious behavior."
        ),
        (
            "Correlate alerts with authentication, endpoint, "
            "and identity-provider logs where available."
        ),
        (
            "Confirm whether suspicious authentication "
            "activity was authorized."
        ),
        (
            "Escalate credible threats according to "
            "organizational incident-response procedures."
        ),
        (
            "Document findings, evidence, and case "
            "disposition before closing investigations."
        ),
    ]

    for number, recommendation in enumerate(
        recommendations,
        start=1,
    ):
        story.append(
            paragraph(
                f"{number}. {recommendation}"
            )
        )

    # ---------------------------------------------
    # LIMITATIONS
    # ---------------------------------------------

    section("7. Scope and Limitations")

    story.append(
        paragraph(
            "This report summarizes authentication "
            "events and rule-based detections from "
            "the selected dataset. Alert severity "
            "is assigned by detection rules and "
            "is not a validated incident risk score."
        )
    )

    story.append(
        paragraph(
            "Authentication patterns may indicate "
            "suspicious activity but cannot alone "
            "establish attacker intent, account "
            "compromise, or data exfiltration."
        )
    )

    story.append(
        paragraph(
            "This report does not include analyst "
            "notes or case dispositions recorded "
            "in other application modules."
        )
    )

    # ---------------------------------------------
    # BUILD PDF
    # ---------------------------------------------

    document.build(story)

    pdf_bytes = buffer.getvalue()
    buffer.close()

    return pdf_bytes
