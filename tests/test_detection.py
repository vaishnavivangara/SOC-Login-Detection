
import unittest
from pathlib import Path
import sys

# Import our actual detection engine
project_root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(project_root / "scripts"))

from detection_engine import SuspiciousLoginDetector


class TestSuspiciousLoginDetection(unittest.TestCase):

    def setUp(self):
        # Fresh detector for each test
        self.detector = SuspiciousLoginDetector(
            failure_threshold=5,
            time_window=300,
            alert_cooldown=300
        )

    def send_failure(self, timestamp):
        return self.detector.process_event(
            timestamp=timestamp,
            source_computer="C100",
            source_account="UserA",
            destination_computer="C200",
            event_type="LogOn",
            outcome="Fail"
        )

    # TEST 1: Below threshold
    def test_01_below_threshold(self):
        for timestamp in [10, 20, 30, 40]:
            self.assertIsNone(self.send_failure(timestamp))

    # TEST 2: Failure threshold reached
    def test_02_failure_threshold(self):
        for timestamp in [10, 20, 30, 40]:
            self.send_failure(timestamp)

        alert = self.send_failure(50)

        self.assertIsNotNone(alert)
        self.assertEqual(alert["failed_logins"], 5)
        self.assertEqual(alert["timestamp"], 50)

    # TEST 3: Sliding window expiration
    def test_03_sliding_window(self):
        for timestamp in [10, 20, 30, 40]:
            self.send_failure(timestamp)

        self.assertIsNone(self.send_failure(400))

    # TEST 4: Alert cooldown
    def test_04_alert_cooldown(self):
        for timestamp in [10, 20, 30, 40, 50]:
            self.send_failure(timestamp)

        for timestamp in [60, 70, 80, 90, 100]:
            self.assertIsNone(self.send_failure(timestamp))

    # TEST 5: Alert after cooldown
    def test_05_alert_after_cooldown(self):
        for timestamp in [10, 20, 30, 40, 50]:
            self.send_failure(timestamp)

        for timestamp in [360, 370, 380, 390]:
            self.send_failure(timestamp)

        alert = self.send_failure(400)

        self.assertIsNotNone(alert)
        self.assertEqual(alert["failed_logins"], 5)
        self.assertEqual(alert["timestamp"], 400)

    # TEST 6: Successful login ignored
    def test_06_successful_login_ignored(self):
        alert = self.detector.process_event(
            timestamp=100,
            source_computer="C100",
            source_account="UserA",
            destination_computer="C200",
            event_type="LogOn",
            outcome="Success"
        )

        self.assertIsNone(alert)

    # TEST 7: Account isolation
    def test_07_account_isolation(self):
        for timestamp in [10, 20, 30]:
            self.detector.process_event(
                timestamp, "C100", "UserA",
                "C200", "LogOn", "Fail"
            )

        for timestamp in [40, 50]:
            alert = self.detector.process_event(
                timestamp, "C100", "UserB",
                "C200", "LogOn", "Fail"
            )
            self.assertIsNone(alert)

        self.assertEqual(len(self.detector.last_alert_time), 0)

    # TEST 8: Source computer isolation
    def test_08_source_computer_isolation(self):
        for timestamp in [10, 20, 30]:
            self.assertIsNone(
                self.detector.process_event(
                    timestamp, "C100", "UserA",
                    "C300", "LogOn", "Fail"
                )
            )

        for timestamp in [40, 50]:
            self.assertIsNone(
                self.detector.process_event(
                    timestamp, "C200", "UserA",
                    "C300", "LogOn", "Fail"
                )
            )

        self.assertEqual(len(self.detector.last_alert_time), 0)

    # TEST 9: No double-counting after alert
    def test_09_no_double_counting(self):
        for timestamp in [10, 20, 30, 40]:
            self.assertIsNone(self.send_failure(timestamp))

        first_alert = self.send_failure(50)
        self.assertIsNotNone(first_alert)

        account_key = ("C100", "UserA")
        self.assertEqual(
            len(self.detector.failed_logins[account_key]),
            0
        )

        for timestamp in [360, 370, 380, 390]:
            self.assertIsNone(self.send_failure(timestamp))

        second_alert = self.send_failure(400)

        self.assertIsNotNone(second_alert)
        self.assertEqual(second_alert["failed_logins"], 5)

    # TEST 10: Exact cooldown boundary
    def test_10_cooldown_boundary(self):
        for timestamp in [10, 20, 30, 40, 50]:
            first_alert = self.send_failure(timestamp)

        self.assertIsNotNone(first_alert)

        for timestamp in [300, 310, 320, 330]:
            self.assertIsNone(self.send_failure(timestamp))

        # 299 seconds after first alert: blocked
        self.assertIsNone(self.send_failure(349))

        # Exactly 300 seconds after first alert: allowed
        alert = self.send_failure(350)

        self.assertIsNotNone(alert)
        self.assertEqual(alert["timestamp"], 350)

    # TEST 11: Sliding window boundary
    def test_11_sliding_window_boundary(self):

        # All failures are within 300 seconds,
        # including the first and last timestamps.
        for timestamp in [10, 50, 100, 200]:
            self.assertIsNone(self.send_failure(timestamp))

        alert = self.send_failure(310)

        self.assertIsNotNone(alert)
        self.assertEqual(alert["failed_logins"], 5)

        # Check that an event 301 seconds old expires
        fresh_detector = SuspiciousLoginDetector(
            failure_threshold=5,
            time_window=300,
            alert_cooldown=300
        )

        for timestamp in [10, 50, 100, 200]:
            fresh_detector.process_event(
                timestamp, "C100", "UserA",
                "C200", "LogOn", "Fail"
            )

        alert = fresh_detector.process_event(
            311, "C100", "UserA",
            "C200", "LogOn", "Fail"
        )

        self.assertIsNone(alert)

    # TEST 12: Non-login events ignored
    def test_12_non_login_event_ignored(self):

        for timestamp in [10, 20, 30, 40, 50]:
            alert = self.detector.process_event(
                timestamp=timestamp,
                source_computer="C100",
                source_account="UserA",
                destination_computer="C200",
                event_type="LogOff",
                outcome="Fail"
            )

            self.assertIsNone(alert)

        # Non-login events must not accumulate failures
        account_key = ("C100", "UserA")
        self.assertEqual(
            len(self.detector.failed_logins[account_key]),
            0
        )


if __name__ == "__main__":
    unittest.main()




