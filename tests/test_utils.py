import unittest
from utils import mask, risk_score, risk_level, format_incident, timestamp


class TestUtils(unittest.TestCase):
    def test_mask(self):
        self.assertEqual(mask("123-45-6789"), "*******6789")
        self.assertEqual(mask("abc"), "****")

    def test_risk_scoring(self):
        self.assertEqual(risk_score([{"severity": "critical"}]), 10)
        self.assertEqual(risk_level(10), "HIGH RISK")
        self.assertEqual(risk_level(5), "LOW RISK")

    def test_format_incidents(self):
        incident = {
            "log_id": "log-001",
            "rule": "pii",
            "severity": "high",
            "evidence": "****6789",
        }
        self.assertEqual(format_incident(incident),
                         "[HIGH] log-001 pii -> ****6789")

    def test_timestamp(self):
        self.assertIsInstance(timestamp(), str)
