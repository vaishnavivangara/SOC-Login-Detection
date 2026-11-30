
from collections import defaultdict, deque


class SuspiciousLoginDetector:

    def __init__(
        self,
        failure_threshold=5,
        time_window=300,
        alert_cooldown=300
    ):
        self.failure_threshold = failure_threshold
        self.time_window = time_window
        self.alert_cooldown = alert_cooldown

        self.failed_logins = defaultdict(deque)
        self.last_alert_time = {}

    def process_event(
        self,
        timestamp,
        source_computer,
        source_account,
        destination_computer,
        event_type,
        outcome
    ):

        # Ignore events that are not failed logons
        if event_type != "LogOn" or outcome != "Fail":
            return None

        # Track failures for each computer/account pair
        account_key = (source_computer, source_account)

        times = self.failed_logins[account_key]
        times.append(timestamp)

        # Remove failures outside the sliding window
        while times and timestamp - times[0] > self.time_window:
            times.popleft()

        # Check whether enough failures occurred
        if len(times) < self.failure_threshold:
            return None

        # Check whether the cooldown is still active
        if account_key in self.last_alert_time:
            elapsed = timestamp - self.last_alert_time[account_key]

            if elapsed < self.alert_cooldown:
                return None

        # Capture the number of failures before clearing
        failure_count = len(times)

        # Record the alert timestamp
        self.last_alert_time[account_key] = timestamp

        # Prevent the same failures from being counted again
        times.clear()

        # Return the security alert
        alert = {
            "source_computer": source_computer,
            "source_account": source_account,
            "destination_computer": destination_computer,
            "failed_logins": failure_count,
            "time_window": self.time_window,
            "timestamp": timestamp
        }

        return alert
