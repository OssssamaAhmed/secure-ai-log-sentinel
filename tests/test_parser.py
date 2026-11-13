import unittest
from parser import LogParser, MalformedLogException, flatten_payload


class TestParser(unittest.TestCase):
    def test_sample(self):
        parser = LogParser("test_data/logs.json")
        self.assertEqual(len(parser.parse()), 14)
        self.assertEqual(parser.skipped, 1)

    def test_empty(self):
        self.assertEqual(LogParser("test_data/empty.json").parse(), [])

    def test_bad(self):
        with self.assertRaises(MalformedLogException):
            LogParser("test_data/bad.json").parse()

    def test_not_list(self):
        with self.assertRaises(MalformedLogException):
            LogParser("test_data/not_list.json").parse()

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            LogParser("test_data/nope.json").parse()

    def test_flatten(self):
        entry = {
            "id": "log-a",
            "request": {
                "messages": [
                    {"role": "user", "content": "hi"},
                ],
            },
            "response": {
                "choices": [
                    {"message": {"role": "assistant", "content": "hello"}},
                ],
            },
        }
        expected = {
            "log_id": "log-a",
            "user_prompt": "hi",
            "assistant_response": "hello",
        }

        self.assertEqual(flatten_payload(entry), expected)

    def test_wrong_type(self):
        result = flatten_payload({"response": "oops"})
        self.assertIsNone(result["assistant_response"])

    def test_not_dict(self):
        self.assertIsNone(flatten_payload("oops"))

    def test_jsonl(self):
        parser = LogParser("test_data/sample.jsonl")
        self.assertEqual(len(parser.parse()), 3)
        self.assertEqual(parser.skipped, 1)
