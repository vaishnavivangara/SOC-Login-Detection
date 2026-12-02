
import unittest

from scripts.detection_engine import SuspiciousLoginDetector


class TestSuspiciousLoginDetector(unittest.TestCase):

    def setUp(self):
        self.detector = SuspiciousLoginDetector(
            failure_threshold=5,
            time_window=300,
            alert_cooldown=300,
        )

    def send_event(
        self,
        timestamp,
        account="admin",
        computer="PC-102",
        outcome="Fail",
        event_type="LogOn",
    ):
        return self.detector.process_event(
            timestamp=timestamp,
            source_computer=computer,
            source_account=account,
            destination_computer="SERVER-01",
            event_type=event_type,
            outcome=outcome,
        )

    def test_five_failures_generate_alert(self):
        alerts = [
            self.send_event(timestamp)
            for timestamp in [0, 30, 60, 90, 120]
        ]

        self.assertTrue(all(a is None for a in alerts[:4]))
        self.assertIsNotNone(alerts[4])
        self.assertEqual(alerts[4]["failed_logins"], 5)

    def test_four_failures_no_alert(self):
        for timestamp in [0, 30, 60, 90]:
            self.assertIsNone(self.send_event(timestamp))

    def test_successful_login_no_alert(self):
        for timestamp in [0, 30, 60, 90, 120]:
            self.assertIsNone(
                self.send_event(timestamp, outcome="Success")
            )

    def test_logoff_no_alert(self):
        for timestamp in [0, 30, 60, 90, 120]:
            self.assertIsNone(
                self.send_event(timestamp, event_type="LogOff")
            )

    def test_different_accounts_separate(self):
        for i in range(4):
            self.assertIsNone(
                self.send_event(i * 20, account="admin")
            )
            self.assertIsNone(
                self.send_event(i * 20 + 10, account="guest")
            )

    def test_old_failures_expire(self):
        for timestamp in [0, 30, 60, 90]:
            self.assertIsNone(self.send_event(timestamp))

        self.assertIsNone(self.send_event(500))

    def test_alert_cooldown(self):
        for timestamp in [0, 10, 20, 30, 40]:
            alert = self.send_event(timestamp)

        self.assertIsNotNone(alert)

        for timestamp in [50, 60, 70, 80, 90]:
            alert = self.send_event(timestamp)

        self.assertIsNone(alert)


if __name__ == "__main__":
    unittest.main()
