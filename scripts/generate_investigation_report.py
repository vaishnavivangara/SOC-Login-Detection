
import csv
from collections import Counter
from pathlib import Path
from datetime import datetime, timezone


PROJECT_ROOT = Path(__file__).resolve().parents[1]

ALERT_FILE = (
    PROJECT_ROOT / "reports" / "suspicious_login_alerts.csv"
)

OUTPUT_FILE = (
    PROJECT_ROOT / "reports" / "soc_investigation_report.md"
)


def main():

    alerts = []

    with open(ALERT_FILE, "r", newline="") as file:
        reader = csv.DictReader(file)
        alerts = list(reader)

    computer_counts = Counter(
        alert["source_computer"] for alert in alerts
    )

    account_counts = Counter(
        alert["source_account"] for alert in alerts
    )

    timestamps = [
        int(alert["timestamp"])
        for alert in alerts
    ]

    total_alerts = len(alerts)

    report = []

    report.append("# SOC Suspicious Login Investigation Report\n")

    report.append(
        f"Report generated: "
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n"
    )

    report.append("## 1. Executive Summary\n")

    report.append(
        f"The detection system generated {total_alerts} "
        "suspicious-login alerts during the analyzed "
        "portion of the LANL authentication dataset.\n"
    )

    report.append(
        f"- Unique source computers: {len(computer_counts)}"
    )

    report.append(
        f"- Unique source accounts: {len(account_counts)}"
    )

    if timestamps:
        report.append(
            f"- First alert timestamp: {min(timestamps)}"
        )
        report.append(
            f"- Last alert timestamp: {max(timestamps)}"
        )

    report.append(
        "\nTimestamps represent seconds from the dataset's "
        "collection start, not calendar dates.\n"
    )

    report.append("## 2. Detection Methodology\n")

    report.append(
        "- Detection rule: Five failed LogOn events "
        "within a 300-second sliding window."
    )

    report.append(
        "- Events grouped by source computer and source account."
    )

    report.append(
        "- Alert cooldown: 300 seconds per computer/account pair."
    )

    report.append(
        "- Detection results represent alerts, "
        "not confirmed security incidents.\n"
    )

    report.append("## 3. Top Source Computers\n")

    report.append("| Computer | Alert Count |")
    report.append("|---|---:|")

    for computer, count in computer_counts.most_common(10):
        report.append(f"| {computer} | {count} |")

    report.append("\n## 4. Top Source Accounts\n")

    report.append("| Account | Alert Count |")
    report.append("|---|---:|")

    for account, count in account_counts.most_common(10):
        report.append(f"| {account} | {count} |")

    report.append("\n## 5. Preliminary Findings\n")

    report.append(
        "Repeated failed authentication events were detected "
        "for several source computer/account combinations."
    )

    report.append(
        "\nPossible explanations include incorrect credentials, "
        "automated services with outdated passwords, "
        "or malicious login attempts."
    )

    report.append(
        "\nThe available alert data alone cannot distinguish "
        "between these explanations.\n"
    )

    report.append("## 6. Recommended Investigation\n")

    report.append(
        "1. Review the raw authentication events for "
        "the most frequently alerted accounts."
    )

    report.append(
        "2. Examine destination computers and authentication patterns."
    )

    report.append(
        "3. Look for successful authentication events "
        "following repeated failures."
    )

    report.append(
        "4. Compare relevant events with the LANL red-team dataset."
    )

    report.append(
        "5. Investigate whether repeated failures are caused "
        "by legitimate service configurations."
    )

    report.append("\n## 7. Conclusion\n")

    report.append(
        "The Python detection system successfully generated "
        "and aggregated suspicious-login alerts. "
        "Additional investigation is required before "
        "classifying any activity as malicious."
    )

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    OUTPUT_FILE.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8"
    )

    print("--------------------------------")
    print("SOC INVESTIGATION REPORT")
    print("--------------------------------")
    print("Total alerts:", total_alerts)
    print("Unique computers:", len(computer_counts))
    print("Unique accounts:", len(account_counts))
    print("Report saved to:", OUTPUT_FILE)
    print("--------------------------------")


if __name__ == "__main__":
    main()
