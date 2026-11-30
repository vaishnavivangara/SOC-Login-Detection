
import gzip
import csv
from pathlib import Path

from detection_engine import SuspiciousLoginDetector


# Project paths
PROJECT_ROOT = Path(__file__).resolve().parents[1]

file_path = PROJECT_ROOT / "logs/raw/auth.txt.gz"
report_path = PROJECT_ROOT / "reports/suspicious_login_alerts.csv"

# Detection configuration
FAILURE_THRESHOLD = 5
TIME_WINDOW = 300
ALERT_COOLDOWN = 300

# Analyze one million authentication records
MAX_RECORDS = 1000000


# Initialize the detection engine
detector = SuspiciousLoginDetector(
    failure_threshold=FAILURE_THRESHOLD,
    time_window=TIME_WINDOW,
    alert_cooldown=ALERT_COOLDOWN
)

alerts = []
records_processed = 0
invalid_records = 0


# Read the compressed authentication dataset
with gzip.open(file_path, "rt") as file:

    for i, line in enumerate(file):

        if i >= MAX_RECORDS:
            break

        records_processed += 1

        fields = line.strip().split(",")

        # Skip records with incorrect field counts
        if len(fields) != 9:
            invalid_records += 1
            continue

        try:
            timestamp = int(fields[0])
        except ValueError:
            invalid_records += 1
            continue

        source_account = fields[1]
        source_computer = fields[3]
        destination_computer = fields[4]
        event_type = fields[7]
        outcome = fields[8]

        # Process the event using our detection engine
        alert = detector.process_event(
            timestamp=timestamp,
            source_computer=source_computer,
            source_account=source_account,
            destination_computer=destination_computer,
            event_type=event_type,
            outcome=outcome
        )

        if alert is not None:
            alerts.append(alert)

            print(
                "ALERT:", alert["source_computer"],
                "| Account:", alert["source_account"],
                "| Failed logons:", alert["failed_logins"],
                "| Timestamp:", alert["timestamp"]
            )


# Create the reports folder if needed
report_path.parent.mkdir(parents=True, exist_ok=True)

# Export alerts to CSV
with open(report_path, "w", newline="") as report_file:

    fieldnames = [
        "source_computer",
        "source_account",
        "destination_computer",
        "failed_logins",
        "time_window",
        "timestamp"
    ]

    writer = csv.DictWriter(
        report_file,
        fieldnames=fieldnames
    )

    writer.writeheader()
    writer.writerows(alerts)


# Display SOC detection summary
print("\n--------------------------------")
print("SOC DETECTION SUMMARY")
print("--------------------------------")
print("Total security alerts:", len(alerts))
print("Detection threshold:", FAILURE_THRESHOLD)
print("Time window:", TIME_WINDOW, "seconds")
print("Alert cooldown:", ALERT_COOLDOWN, "seconds")
print("Records examined:", records_processed)
print("Invalid records:", invalid_records)
print("Security report saved to:", report_path)
print("--------------------------------")




