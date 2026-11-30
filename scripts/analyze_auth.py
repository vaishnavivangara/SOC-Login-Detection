

import gzip
from collections import Counter

file_path = "logs/raw/auth.txt.gz"

failed_logins = Counter()

with gzip.open(file_path, "rt") as file:
    for i, line in enumerate(file):

        if i >= 100000:
            break

        fields = line.strip().split(",")

        if len(fields) != 9:
            continue

        source_computer = fields[3]
        timestamp = int(fields[0])
       
        event_type = fields[7]
        outcome = fields[8]

        if event_type == "LogOn" and outcome == "Fail":
            failed_logins[source_computer] += 1

            if source_computer == "C2752":
                print(
                    "Time:", timestamp,
                    "| Source computer:", source_computer,
                    "| Source account:", fields[1]
                )

print("Top 10 source computers with failed LogOn events:")

for computer, count in failed_logins.most_common(10):
    print(computer, ":", count)