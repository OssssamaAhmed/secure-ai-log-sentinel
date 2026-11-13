import unittest
from parser import LogParser
from rules import PromptInjectionDetector, PIIDetector
from detector import ThreatSentinel
from utils import risk_score
from main import run


class TestPipeline(unittest.TestCase):
    def setUp(self):
        self.sentinel = ThreatSentinel(
            [PromptInjectionDetector(), PIIDetector()]
        )
        logs = LogParser("test_data/logs.json").parse()
        self.incidents = self.sentinel.analyze(logs)

    def test_four_incidents(self):
        self.assertEqual(len(self.incidents), 4)

    def test_summary_and_score(self):
        summary = self.sentinel.summary(self.incidents)
        self.assertEqual(summary, {"high": 3, "critical": 1})
        self.assertEqual(risk_score(self.incidents), 31)

    def test_incident_order(self):
        ids = [incident["log_id"] for incident in self.incidents]
        self.assertEqual(ids, ["log-004", "log-007", "log-009", "log-012"])

    def test_bad_file_fails_politely(self):
        self.assertEqual(run("test_data/bad.json"), 1)

    def test_duplicate_ids_are_not_collapsed(self):
        sentinel = ThreatSentinel([PIIDetector()])
        first = {
            "log_id": "dup",
            "user_prompt": "sss 123-45-6789",
            "assistant_response": None,
        }
        second = {
            "log_id": "dup",
            "user_prompt": "sss 987-65-4321",
            "assistant_response": None,
        }
        incidents = sentinel.analyze([first, second])
        self.assertEqual(len(incidents), 2)

    def test_duplicate_by_position(self):
        duplicate_logs = [
            {"log_id": "log-001", "user_prompt": "My SSN is 123-45-6789"},
            {"log_id": "log-001", "user_prompt": "My SSN is 123-45-6780"},
        ]
        incidents = self.sentinel.analyze(duplicate_logs)
        self.assertEqual(len(incidents), 2)

    def test_run_happy_path(self):
        result = run("test_data/logs.json")
        self.assertEqual(result, 0)
