
import csv
from collections import Counter
from pathlib import Path


# Locate the project directory
PROJECT_ROOT = Path(__file__).resolve().parents[1]

# Path to the generated security report
REPORT_PATH = (
    PROJECT_ROOT
    / "reports"
    / "suspicious_login_alerts.csv"
)

# Store alert counts
computer_alerts = Counter()
account_alerts = Counter()

total_alerts = 0


# Read the security report
with open(REPORT_PATH, "r", newline="") as file:

    reader = csv.DictReader(file)

    for row in reader:

        source_computer = row["source_computer"]
        source_account = row["source_account"]

        computer_alerts[source_computer] += 1
        account_alerts[source_account] += 1

        total_alerts += 1


# Display analysis summary
print("\n--------------------------------")
print("SOC SECURITY ALERT ANALYSIS")
print("--------------------------------")

print("Total alerts analyzed:", total_alerts)

print("\nTOP 10 COMPUTERS BY ALERT COUNT")
print("--------------------------------")

for computer, count in computer_alerts.most_common(10):
    print(computer, "| Alerts:", count)


print("\nTOP 10 ACCOUNTS BY ALERT COUNT")
print("--------------------------------")

for account, count in account_alerts.most_common(10):
    print(account, "| Alerts:", count)


print("\nUnique computers:", len(computer_alerts))
print("Unique accounts:", len(account_alerts))

print("--------------------------------")
