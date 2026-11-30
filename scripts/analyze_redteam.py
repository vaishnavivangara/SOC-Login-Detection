import gzip
from collections import Counter

file_path = "logs/raw/redteam.txt.gz"

source_counts = Counter()

with gzip.open(file_path, "rt") as file:
    for line in file:
        fields = line.strip().split(",")
        source_computer = fields[2]
        source_counts[source_computer] += 1

print("Red-team events by source computer:")

for computer, count in source_counts.most_common():
    print(computer, ":", count)
    