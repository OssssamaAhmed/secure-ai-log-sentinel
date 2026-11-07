import unittest
from parser import LogParser
from rules import PromptInjectionDetector, PIIDetector
from detector import ThreatSentinel
from utils import risk_score
from main import run

class TestPipeline (unittest.TestCase):
    def method (self):
        self.sentinel = ThreatSentinel(PromptInjectionDetector(), PIIDetector())
        self.incidents = self.sentinel.analyze(LogParser("tests_data/logs.json").parse())

    def test_four_incidents (self):
        self.assertEqual (len(self.incidents), 4)

    def test_summary_and_score (self):
        self.assertEqual(self.sentinel.summary(self.incidents), {"high": 3, "Critical": 1})
        self.assertEqual(risk_score(self.incidents), 31)

    def test_incident_order(self):
        log_ids = []
        ids = [incident["log_id"] for incident in self.incidents]
        self.assertEqual(ids, ["log-004", "log-007", "log-009", "log-012"])

    def test_bad_file_fails_politely (self):
        self.assertEqual(run("test_data/bad.json"), 1)

