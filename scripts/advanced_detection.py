
from collections import defaultdict, deque


class AdvancedThreatDetector:
    """
    Detects two authentication security patterns:

    1. Password spraying indicators:
       One source computer fails to log in to
       multiple different accounts.

    2. Failed logins followed by success:
       Several failures from a computer/account
       pair followed by a successful login.
    """

    def __init__(
        self,
        spray_account_threshold=5,
        spray_window=600,
        success_failure_threshold=3,
        success_window=300,
        alert_cooldown=300,
    ):
        if spray_account_threshold < 2:
            raise ValueError(
                "Spray account threshold must be at least 2."
            )

        if success_failure_threshold < 1:
            raise ValueError(
                "Success failure threshold must be at least 1."
            )

        if spray_window <= 0 or success_window <= 0:
            raise ValueError(
                "Detection windows must be positive."
            )

        if alert_cooldown < 0:
            raise ValueError(
                "Alert cooldown cannot be negative."
            )

        self.spray_account_threshold = spray_account_threshold
        self.spray_window = spray_window
        self.success_failure_threshold = success_failure_threshold
        self.success_window = success_window
        self.alert_cooldown = alert_cooldown

        self.spray_failures = defaultdict(deque)
        self.login_failures = defaultdict(deque)

        self.last_spray_alert = {}
        self.last_success_alert = {}

    def process_event(
        self,
        timestamp,
        source_computer,
        source_account,
        destination_computer,
        event_type,
        outcome,
    ):
        """
        Process one authentication event.

        Returns a list because a single event
        may generate multiple alert types.
        """

        alerts = []

        if event_type != "LogOn":
            return alerts

        account_key = (
            source_computer,
            source_account,
        )

        # ==================================
        # FAILED LOGIN EVENTS
        # ==================================

        if outcome == "Fail":

            # Track failures for password spraying.
            spray_events = self.spray_failures[
                source_computer
            ]

            spray_events.append(
                (timestamp, source_account)
            )

            while (
                spray_events
                and timestamp - spray_events[0][0]
                > self.spray_window
            ):
                spray_events.popleft()

            unique_accounts = {
                account
                for _, account in spray_events
            }

            if (
                len(unique_accounts)
                >= self.spray_account_threshold
            ):
                last_alert = self.last_spray_alert.get(
                    source_computer
                )

                if (
                    last_alert is None
                    or timestamp - last_alert
                    >= self.alert_cooldown
                ):
                    alerts.append(
                        {
                            "alert_type": "Password Spraying",
                            "timestamp": timestamp,
                            "source_computer": source_computer,
                            "source_account": source_account,
                            "destination_computer": destination_computer,
                            "evidence_count": len(unique_accounts),
                            "time_window": self.spray_window,
                            "description": (
                                f"{len(unique_accounts)} "
                                "different accounts had "
                                "failed logins from the "
                                "same source computer."
                            ),
                        }
                    )

                    self.last_spray_alert[
                        source_computer
                    ] = timestamp

            # Track failures for later success.
            failures = self.login_failures[
                account_key
            ]

            failures.append(timestamp)

            while (
                failures
                and timestamp - failures[0]
                > self.success_window
            ):
                failures.popleft()

        # ==================================
        # SUCCESSFUL LOGIN EVENTS
        # ==================================

        elif outcome == "Success":

            failures = self.login_failures[
                account_key
            ]

            while (
                failures
                and timestamp - failures[0]
                > self.success_window
            ):
                failures.popleft()

            failure_count = len(failures)

            if (
                failure_count
                >= self.success_failure_threshold
            ):
                last_alert = self.last_success_alert.get(
                    account_key
                )

                if (
                    last_alert is None
                    or timestamp - last_alert
                    >= self.alert_cooldown
                ):
                    alerts.append(
                        {
                            "alert_type": "Failures Followed by Success",
                            "timestamp": timestamp,
                            "source_computer": source_computer,
                            "source_account": source_account,
                            "destination_computer": destination_computer,
                            "evidence_count": failure_count,
                            "time_window": self.success_window,
                            "description": (
                                f"{failure_count} failed "
                                "logins were followed by "
                                "a successful login."
                            ),
                        }
                    )

                    self.last_success_alert[
                        account_key
                    ] = timestamp

            # Clear failures after success.
            failures.clear()

        return alerts
