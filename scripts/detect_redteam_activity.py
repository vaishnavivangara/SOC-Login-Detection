
import csv
import gzip
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

AUTH_WINDOW_FILE = (
    PROJECT_ROOT / "reports/redteam_window_events.csv"
)

REDTEAM_FILE = (
    PROJECT_ROOT / "logs/raw/redteam.txt.gz"
)

OUTPUT_FILE = (
    PROJECT_ROOT / "reports/known_redteam_matches.csv"
)


def load_redteam_events():

    events = set()

    with gzip.open(REDTEAM_FILE, "rt") as file:

        for line in file:

            fields = line.strip().split(",")

            if len(fields) != 4:
                continue

            try:
                timestamp = int(fields[0])
            except ValueError:
                continue

            event_key = (
                timestamp,
                fields[1],
                fields[2],
                fields[3]
            )

            events.add(event_key)

    return events


def detect_known_redteam_activity():

    redteam_events = load_redteam_events()

    matches = []

    with open(AUTH_WINDOW_FILE, "r", newline="") as file:

        reader = csv.DictReader(file)

        for row in reader:

            event_key = (
                int(row["timestamp"]),
                row["source_account"],
                row["source_computer"],
                row["destination_computer"]
            )

            if event_key in redteam_events:

                matches.append({
                    "timestamp": row["timestamp"],
                    "source_account": row["source_account"],
                    "source_computer": row["source_computer"],
                    "destination_computer": row["destination_computer"],
                    "event_type": row["event_type"],
                    "outcome": row["outcome"],
                    "detection_type": "Known Red-Team Event Match"
                })

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    fieldnames = [
        "timestamp",
        "source_account",
        "source_computer",
        "destination_computer",
        "event_type",
        "outcome",
        "detection_type"
    ]

    with open(OUTPUT_FILE, "w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(matches)

    print("\n--------------------------------")
    print("KNOWN RED-TEAM ACTIVITY DETECTION")
    print("--------------------------------")
    print("Known red-team event signatures:", len(redteam_events))
    print("Exact authentication matches:", len(matches))
    print("Report saved to:", OUTPUT_FILE)
    print("--------------------------------")

    for match in matches[:10]:
        print(
            "MATCH:",
            match["source_computer"],
            "->",
            match["destination_computer"],
            "| Account:",
            match["source_account"],
            "| Time:",
            match["timestamp"],
            "| Outcome:",
            match["outcome"]
        )


if __name__ == "__main__":
    detect_known_redteam_activity()
