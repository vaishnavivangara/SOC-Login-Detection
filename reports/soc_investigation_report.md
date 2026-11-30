# SOC Suspicious Login Investigation Report

Report generated: 2026-11-30 16:57 UTC

## 1. Executive Summary

The detection system generated 126 suspicious-login alerts during the analyzed portion of the LANL authentication dataset.

- Unique source computers: 10
- Unique source accounts: 10
- First alert timestamp: 62
- Last alert timestamp: 10202

Timestamps represent seconds from the dataset's collection start, not calendar dates.

## 2. Detection Methodology

- Detection rule: Five failed LogOn events within a 300-second sliding window.
- Events grouped by source computer and source account.
- Alert cooldown: 300 seconds per computer/account pair.
- Detection results represent alerts, not confirmed security incidents.

## 3. Top Source Computers

| Computer | Alert Count |
|---|---:|
| C2479 | 33 |
| C2752 | 31 |
| C1929 | 25 |
| C3131 | 15 |
| C2653 | 14 |
| C2649 | 3 |
| C1596 | 2 |
| C1795 | 1 |
| C4093 | 1 |
| C5791 | 1 |

## 4. Top Source Accounts

| Account | Alert Count |
|---|---:|
| C2480$@DOM1 | 33 |
| C2753$@DOM1 | 31 |
| U199@DOM1 | 25 |
| C3131$@DOM1 | 15 |
| C2653$@DOM1 | 14 |
| C2649$@DOM1 | 3 |
| U7353@C1596 | 2 |
| C1794$@DOM1 | 1 |
| C10$@DOM1 | 1 |
| C911$@DOM1 | 1 |

## 5. Preliminary Findings

Repeated failed authentication events were detected for several source computer/account combinations.

Possible explanations include incorrect credentials, automated services with outdated passwords, or malicious login attempts.

The available alert data alone cannot distinguish between these explanations.

## 6. Recommended Investigation

1. Review the raw authentication events for the most frequently alerted accounts.
2. Examine destination computers and authentication patterns.
3. Look for successful authentication events following repeated failures.
4. Compare relevant events with the LANL red-team dataset.
5. Investigate whether repeated failures are caused by legitimate service configurations.

## 7. Conclusion

The Python detection system successfully generated and aggregated suspicious-login alerts. Additional investigation is required before classifying any activity as malicious.
