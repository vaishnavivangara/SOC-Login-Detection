
# SOC Analyst Project: Suspicious Login Detection System

## Project Overview

A Python-based Security Operations Center (SOC) project
that analyzes authentication logs to identify suspicious
login patterns and correlate authentication events with
known red-team activity.

The project uses the Los Alamos National Laboratory (LANL)
authentication and red-team datasets.

It demonstrates log analysis, threat detection,
security event correlation, automated testing,
and incident investigation.

## Key Features

- Processes compressed authentication logs using Python
- Detects repeated failed login attempts
- Uses a sliding time window for detection
- Implements alert cooldowns
- Tracks activity by source computer and account
- Exports security alerts to CSV
- Identifies frequently alerted computers and accounts
- Generates a Markdown SOC investigation report
- Correlates authentication events with known red-team activity
- Includes 12 automated unit tests

## Technologies Used

- Python 3
- CSV
- gzip
- collections (Counter, defaultdict, deque)
- pathlib
- unittest
- Visual Studio Code
- Git and GitHub

## Detection Rule 1: Suspicious Failed Logins

The system generates an alert when:

- At least 5 failed LogOn events occur
- Within a 300-second sliding window
- For the same source computer and source account

A 300-second cooldown limits repeated alerts.

The system clears accumulated failures after generating
an alert to avoid immediately reusing the same failures.

### Example Alert

```text
ALERT: C2653
Account: C2653$@DOM1
Failed logons: 5
Timestamp: 62
```

## Detection Rule 2: Known Red-Team Event Correlation

The project compares authentication events against
the labeled LANL red-team dataset.

Exact matching uses:

- Timestamp
- Source account
- Source computer
- Destination computer

This correlation identifies events already present in
the labeled dataset. It is not an independent detector
of previously unknown attacks.

## Results

### Failed-Login Detection

| Metric | Result |
|---|---:|
| Authentication records analyzed | 1,000,000 |
| Security alerts generated | 126 |
| Unique alerted source computers | 10 |
| Unique alerted source accounts | 10 |
| Invalid records | 0 |

### Red-Team Investigation

| Metric | Result |
|---|---:|
| Red-team records loaded | 749 |
| Unique red-team signatures | 715 |
| Exact matches in extracted window | 2 |

The two matched authentication events were successful
logons involving source computer C17693.

This demonstrates a limitation of failed-login-only
detection: malicious activity can also involve
successful authentication.

## Automated Testing

The project includes 12 unit tests covering:

1. Below-threshold activity
2. Detection threshold
3. Sliding-window expiration
4. Alert cooldown
5. Alert after cooldown
6. Successful logins ignored
7. Account isolation
8. Source computer isolation
9. Prevention of double-counting
10. Cooldown boundary
11. Sliding-window boundary
12. Non-login events ignored

Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

## Project Structure

```text
SOC-Login-Detection/
├── scripts/
│   ├── analyze_auth.py
│   ├── analyze_redteam.py
│   ├── analyze_alerts.py
│   ├── detection_engine.py
│   ├── detect_suspicious_logins.py
│   ├── generate_investigation_report.py
│   ├── compare_redteam.py
│   ├── analyze_redteam_window.py
│   ├── investigate_redteam_event.py
│   └── detect_redteam_activity.py
├── tests/
│   └── test_detection.py
├── reports/
│   ├── suspicious_login_alerts.csv
│   ├── soc_investigation_report.md
│   ├── redteam_comparison.csv
│   ├── redteam_event_investigation.csv
│   └── known_redteam_matches.csv
├── logs/
│   └── raw/
├── .gitignore
└── README.md
```

## How to Run

1. Clone the repository.
2. Download the LANL authentication and red-team datasets
   from their authorized source.
3. Place the compressed files in `logs/raw/`:
   - `auth.txt.gz`
   - `redteam.txt.gz`
4. Run the failed-login detector:

```bash
python3 scripts/detect_suspicious_logins.py
```

5. Analyze alerts:

```bash
python3 scripts/analyze_alerts.py
```

6. Generate the investigation report:

```bash
python3 scripts/generate_investigation_report.py
```

7. Run the unit tests:

```bash
python3 -m unittest discover -s tests -v
```

The red-team investigation scripts use extracted
authentication-window files generated during analysis.

## Security Findings

Repeated failed logons were observed for several
computer/account combinations.

The findings require additional investigation because
failed authentication attempts may result from
misconfiguration, outdated credentials, or malicious activity.

Separately, two successful authentication events matched
known labeled red-team records.

These findings illustrate the value of combining
behavioral detection with threat intelligence and
event correlation.

## Limitations

- Failed-login detection alone cannot identify every attack.
- Detection results are not confirmed security incidents.
- Red-team correlation requires labeled reference events.
- The initial failed-login analysis used the first million
  authentication records rather than the entire dataset.
- Additional detection rules and broader validation would
  improve coverage.

## Future Improvements

- Add independent suspicious-successful-login detection
- Develop SOC dashboards and visualizations
- Add detection severity and risk scoring
- Expand analysis to larger datasets
- Evaluate false positives and detection coverage
- Integrate alerts with SIEM-style workflows

## Skills Demonstrated

- Security log analysis
- SOC alert investigation
- Python scripting
- Authentication anomaly detection
- Sliding-window algorithms
- Security event correlation
- Automated unit testing
- Technical security reporting

## Disclaimer

This project is intended for educational cybersecurity
research using the LANL dataset.

The dataset is not included in this repository.
```
