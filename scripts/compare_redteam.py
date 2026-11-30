
import csv
import gzip
from pathlib import Path


# Project directory
PROJECT_ROOT = Path(__file__).resolve().parents[1]

# Input files
ALERT_FILE = (
    PROJECT_ROOT / "reports" / "suspicious_login_alerts.csv"
)

REDTEAM_FILE = (
    PROJECT_ROOT / "logs" / "raw" / "redteam.txt.gz"
)

# Output file
OUTPUT_FILE = (
    PROJECT_ROOT / "reports" / "redteam_comparison.csv"
)

# Maximum allowed time difference
TIME_TOLERANCE = 300


def main():

    alerts = []

    # Read generated security alerts
    with open(ALERT_FILE, "r", newline="") as file:

        reader = csv.DictReader(file)

        for row in reader:

            alerts.append({
                "timestamp": int(row["timestamp"]),
                "source_computer": row["source_computer"],
                "source_account": row["source_account"]
            })

    redteam_events = []

    # Read compressed red-team dataset
    with gzip.open(REDTEAM_FILE, "rt") as file:

        for line in file:

            fields = line.strip().split(",")

            # LANL red-team records contain 4 columns
            if len(fields) != 4:
                continue

            try:
                timestamp = int(fields[0])
            except ValueError:
                continue

            redteam_events.append({
                "timestamp": timestamp,
                "source_account": fields[1],
                "source_computer": fields[2],
                "destination_computer": fields[3]
            })

    matches = []

    # Compare alerts against red-team activity
    for alert in alerts:

        for event in redteam_events:

            same_computer = (
                alert["source_computer"]
                == event["source_computer"]
            )

            close_in_time = (
                abs(
                    alert["timestamp"]
                    - event["timestamp"]
                ) <= TIME_TOLERANCE
            )

            if same_computer and close_in_time:

                matches.append({
                    "alert_timestamp": alert["timestamp"],
                    "redteam_timestamp": event["timestamp"],
                    "source_computer": alert["source_computer"],
                    "alert_account": alert["source_account"],
                    "redteam_account": event["source_account"],
                    "time_difference": abs(
                        alert["timestamp"]
                        - event["timestamp"]
                    )
                })

    # Create output directory
    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    fieldnames = [
        "alert_timestamp",
        "redteam_timestamp",
        "source_computer",
        "alert_account",
        "redteam_account",
        "time_difference"
    ]

    # Save comparison results
    with open(OUTPUT_FILE, "w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(matches)

    # Display results
    print("\n--------------------------------")
    print("SOC RED-TEAM COMPARISON")
    print("--------------------------------")

    print("Security alerts:", len(alerts))
    print("Known red-team events:", len(redteam_events))
    print("Potential event overlaps:", len(matches))

    print(
        "Unique matched computers:",
        len({
            match["source_computer"]
            for match in matches
        })
    )

    print("Comparison saved to:", OUTPUT_FILE)
    print("--------------------------------")

    if matches:

        print("\nPotential overlaps:")

        for match in matches[:10]:

            print(
                match["source_computer"],
                "| Alert time:",
                match["alert_timestamp"],
                "| Red-team time:",
                match["redteam_timestamp"],
                "| Difference:",
                match["time_difference"],
                "seconds"
            )

    else:

        print(
            "\nNo overlaps found using the current "
            "computer and time matching criteria."
        )


if __name__ == "__main__":
    main()
