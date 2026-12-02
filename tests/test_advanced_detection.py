
import unittest

from scripts.advanced_detection import AdvancedThreatDetector


class TestAdvancedThreatDetector(unittest.TestCase):

    def send_event(
        self,
        detector,
        timestamp,
        account,
        outcome,
        computer="PC-102",
    ):
        return detector.process_event(
            timestamp=timestamp,
            source_computer=computer,
            source_account=account,
            destination_computer="SERVER-01",
            event_type="LogOn",
            outcome=outcome,
        )

    def test_password_spraying(self):
        detector = AdvancedThreatDetector(
            spray_account_threshold=5,
            spray_window=600,
        )

        all_alerts = []

        for i in range(5):
            all_alerts.extend(
                self.send_event(
                    detector,
                    timestamp=i * 30,
                    account=f"user{i + 1}",
                    outcome="Fail",
                )
            )

        spraying = [
            a for a in all_alerts
            if a["alert_type"] == "Password Spraying"
        ]

        self.assertEqual(len(spraying), 1)
        self.assertEqual(spraying[0]["evidence_count"], 5)

    def test_failures_followed_by_success(self):
        detector = AdvancedThreatDetector(
            success_failure_threshold=3,
            success_window=300,
        )

        for timestamp in [0, 30, 60]:
            self.send_event(
                detector, timestamp, "admin", "Fail"
            )

        alerts = self.send_event(
            detector, 90, "admin", "Success"
        )

        success_alerts = [
            a for a in alerts
            if a["alert_type"]
            == "Failures Followed by Success"
        ]

        self.assertEqual(len(success_alerts), 1)
        self.assertEqual(
            success_alerts[0]["evidence_count"], 3
        )

    def test_normal_successful_logins(self):
        detector = AdvancedThreatDetector()

        for timestamp in [0, 30, 60, 90]:
            alerts = self.send_event(
                detector,
                timestamp,
                "employee",
                "Success",
            )
            self.assertEqual(alerts, [])

    def test_spraying_requires_distinct_accounts(self):
        detector = AdvancedThreatDetector(
            spray_account_threshold=5,
        )

        all_alerts = []

        for i in range(10):
            all_alerts.extend(
                self.send_event(
                    detector,
                    i * 10,
                    "same_user",
                    "Fail",
                )
            )

        spraying = [
            a for a in all_alerts
            if a["alert_type"] == "Password Spraying"
        ]

        self.assertEqual(len(spraying), 0)

    def test_expired_failures_no_success_alert(self):
        detector = AdvancedThreatDetector(
            success_failure_threshold=3,
            success_window=300,
        )

        for timestamp in [0, 30, 60]:
            self.send_event(
                detector, timestamp, "admin", "Fail"
            )

        alerts = self.send_event(
            detector, 1000, "admin", "Success"
        )

        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()
