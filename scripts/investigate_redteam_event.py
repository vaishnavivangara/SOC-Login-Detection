
import csv
import gzip
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

WINDOW_FILE = (
    PROJECT_ROOT / "reports/redteam_window_events.csv"
)

REDTEAM_FILE = (
    PROJECT_ROOT / "logs/raw/redteam.txt.gz"
)

OUTPUT_FILE = (
    PROJECT_ROOT / "reports/redteam_event_investigation.csv"
)

TIME_TOLERANCE = 300


def main():

    # Read first known red-team event
    first_event = None

    with gzip.open(REDTEAM_FILE, "rt") as file:
        for line in file:
            fields = line.strip().split(",")

            if len(fields) != 4:
                continue

            try:
                timestamp = int(fields[0])
            except ValueError:
                continue

            first_event = {
                "timestamp": timestamp,
                "source_account": fields[1],
                "source_computer": fields[2],
                "destination_computer": fields[3]
            }
            break

    if first_event is None:
        print("No valid red-team event found.")
        return

    matches = []

    # Read previously extracted authentication window
    with open(WINDOW_FILE, "r", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            timestamp = int(row["timestamp"])

            # Match the red-team source computer
            if row["source_computer"] != first_event["source_computer"]:
                continue

            # Match the red-team source account
            if row["source_account"] != first_event["source_account"]:
                continue

            # Match the destination computer
            if row["destination_computer"] != first_event["destination_computer"]:
                continue

            # Match events within the time tolerance
            if abs(timestamp - first_event["timestamp"]) > TIME_TOLERANCE:
                continue

            matches.append(row)

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    fieldnames = [
        "timestamp",
        "source_account",
        "destination_account",
        "source_computer",
        "destination_computer",
        "authentication_type",
        "logon_type",
        "event_type",
        "outcome"
    ]

    with open(OUTPUT_FILE, "w", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )
        writer.writeheader()
        writer.writerows(matches)

    print("\n--------------------------------")
    print("RED-TEAM EVENT INVESTIGATION")
    print("--------------------------------")

    print("Known red-team timestamp:", first_event["timestamp"])
    print("Source account:", first_event["source_account"])
    print("Source computer:", first_event["source_computer"])
    print("Destination computer:", first_event["destination_computer"])
    print("Matching authentication events:", len(matches))

    print("\nMATCHED EVENTS")
    print("--------------------------------")

    for event in matches:
        print(
            "Time:", event["timestamp"],
            "| Event:", event["event_type"],
            "| Outcome:", event["outcome"],
            "| Logon type:", event["logon_type"]
        )

    print("\nReport saved to:", OUTPUT_FILE)
    print("--------------------------------")


if __name__ == "__main__":
    main()

