
import csv
import gzip
from pathlib import Path
from collections import Counter


PROJECT_ROOT = Path(__file__).resolve().parents[1]

AUTH_FILE = PROJECT_ROOT / "logs/raw/auth.txt.gz"
REDTEAM_FILE = PROJECT_ROOT / "logs/raw/redteam.txt.gz"

OUTPUT_FILE = (
    PROJECT_ROOT / "reports/redteam_window_events.csv"
)

WINDOW_SECONDS = 300


def main():

    # Read the first valid red-team event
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
        print("No valid red-team events found.")
        return

    start_time = max(
        0,
        first_event["timestamp"] - WINDOW_SECONDS
    )

    end_time = first_event["timestamp"] + WINDOW_SECONDS

    print("First red-team event:", first_event)
    print("Analysis window:", start_time, "to", end_time)

    events = []
    records_examined = 0

    # Stream the compressed authentication dataset
    with gzip.open(AUTH_FILE, "rt") as file:

        for line in file:
            records_examined += 1

            fields = line.strip().split(",")

            if len(fields) != 9:
                continue

            try:
                timestamp = int(fields[0])
            except ValueError:
                continue

            if timestamp < start_time:
                continue

            # Authentication dataset is expected to be
            # ordered chronologically
            if timestamp > end_time:
                break

            events.append({
                "timestamp": timestamp,
                "source_account": fields[1],
                "destination_account": fields[2],
                "source_computer": fields[3],
                "destination_computer": fields[4],
                "authentication_type": fields[5],
                "logon_type": fields[6],
                "event_type": fields[7],
                "outcome": fields[8]
            })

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
        writer.writerows(events)

    # Analyze events associated with the red-team source
    related_events = [
        event for event in events
        if event["source_computer"]
        == first_event["source_computer"]
    ]

    outcomes = Counter(
        event["outcome"] for event in related_events
    )

    print("\n--------------------------------")
    print("RED-TEAM WINDOW ANALYSIS")
    print("--------------------------------")
    print("Authentication records examined:", records_examined)
    print("Events in time window:", len(events))
    print("Events from red-team source computer:", len(related_events))
    print("Outcomes for red-team source:", dict(outcomes))
    print("Report saved to:", OUTPUT_FILE)
    print("--------------------------------")


if __name__ == "__main__":
    main()
