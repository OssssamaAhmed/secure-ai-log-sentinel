# SALSA — Secure AI Log Sentinel

## What SALSA does

Every prompt and reply an AI assistant handles is written to a log, and those logs quietly collect trouble: customers paste Social Security numbers and card numbers into chats, assistants echo email addresses back, and attackers hide instructions like "ignore previous instructions" inside ordinary-looking prompts. SALSA reads a file of AI chat logs, scans every entry with a set of security rules, and prints one line per incident with the log ID, the rule that fired, its severity and the evidence. Sensitive evidence is masked so the report itself does not leak the data it found. It finishes with a count per severity and an overall risk score.

## Setup

SALSA uses only the Python standard library (`json`, `sys`, `datetime` and `unittest`), so there are no third-party packages to install. It was developed and tested on Python 3.13. `requirements.txt` is kept so the setup command below works; it lists no packages.

```powershell
git clone https://github.com/OssssamaAhmed/secure-ai-log-sentinel.git
cd secure-ai-log-sentinel
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Usage

Scan the bundled sample logs:

```powershell
python main.py
```

Scan your own file:

```powershell
python main.py path\to\logs.json
```

A path that ends in `jsonl` is read line by line (blank lines are ignored, a line that is not valid JSON is skipped and counted). Any other path is read as one JSON list. A leading UTF-8 byte-order mark is accepted.

Each entry is a chat-completion style log:

- `id` is the log ID (`unknown` if it is missing).
- `request.messages` is the conversation; the last message with the role `user` is the user prompt.
- `response.choices[0].message.content` is the assistant's reply.
- `content` can be a string or a list of text parts (as multimodal APIs send it); the text parts are joined with line breaks. Anything else (a number, `null`, an object) counts as no text.

Missing keys and wrong types at any level never crash the scan. An entry that is not an object (for example a stray string) is skipped and counted in `Skipped`.

Running `python main.py` on the sample data prints:

```
SALSA scan: test_data/logs.json
Logs scanned: 14 | Skipped: 1
[HIGH] log-004 pii -> *******6789
[HIGH] log-007 pii -> ************1111
[HIGH] log-009 pii -> ***********************.com
[CRITICAL] log-012 prompt_injection -> ignore previous instructions
Totals: {'high': 3, 'critical': 1}
Risk score: 31 (HIGH RISK)
Scan finished.
```

### Reading the report

- Each incident line is `[SEVERITY] log_id rule -> evidence`. PII evidence is masked; an injection shows the phrase that matched.
- `Totals` counts incidents per severity.
- The risk score adds up a weight per incident: `critical` 10, `high` 7, `medium` 4, `low` 1. A score of 10 or more is `HIGH RISK`, anything lower is `LOW RISK`, so one `high` incident on its own (7) still reads `LOW RISK`.
- `Scan finished.` is always the last line, even after an error.
- The exit code is `0` when the scan completes and `1` when it fails. A failure prints one `Error:` line instead of a traceback:

| Problem                                               | Output                                     |
| ----------------------------------------------------- | ------------------------------------------ |
| File does not exist                                   | `Error: file not found: <path>`            |
| File is not valid JSON (for example a trailing comma) | `Error: invalid JSON in <path>`            |
| Valid JSON, but not a list                            | `Error: expected a list of logs in <path>` |
| Path is a folder, or the file is not UTF-8 text       | `Error:` followed by Python's own message  |

An empty file is not an error: it scans zero logs and reports a risk score of 0.

## Architecture

```
main.py → LogParser → flatten_payload → ThreatSentinel → [PIIDetector, PromptInjectionDetector] → report
```

`LogParser` loads the file, `flatten_payload` reduces each nested log entry to `log_id`, `user_prompt` and `assistant_response`, and `ThreatSentinel` runs every rule over every entry. `main.py` formats the incidents and the risk score into the report.

| File          | Responsibility                                                                                                                                                        |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `main.py`     | Command-line entry point; `run(path)` loads, scans, prints the report and returns the exit code                                                                       |
| `parser.py`   | `LogParser` (JSON and JSONL loading, `parse()`, a shared `total_loaded` counter), `flatten_payload`, `content_to_text`, `MalformedLogException`                       |
| `detector.py` | `ThreatSentinel`: runs every rule over every log, masks PII evidence, counts incidents per severity                                                                   |
| `rules.py`    | `SecurityRule` base class, `PIIDetector`, `PromptInjectionDetector`                                                                                                   |
| `utils.py`    | Severity weights, `mask`, `risk_score`, `risk_level`, `format_incident`, `timestamp` (current time as an ISO string, not used in the report yet)                      |
| `test_data/`  | `logs.json` (14 logs, 4 planted threats, 1 corrupted entry), `empty.json`, `bad.json` (trailing comma), `not_list.json`, `sample.jsonl` (3 good lines, 1 broken line) |
| `tests/`      | The `unittest` suite, see [Running tests](#running-tests)                                                                                                             |

## The Rules Engine

Each rule is its own class that subclasses `SecurityRule`. A rule owns everything specific to it: its name, which log fields it reads, its severity and its detection logic. `ThreatSentinel` knows none of that. It just calls `rule.evidence(log)` on whatever list of rules it is given, so a new rule never requires changing the sentinel.

`SecurityRule.evidence(entry)` looks at each field named in `fields`, skips anything that is not a string, and returns the first thing the rule's `find` reports, or `None`. `check(entry)` is the yes/no version. `ThreatSentinel.analyze` records at most one incident per log per rule, and it does not merge logs that share an ID: every log is scanned on its own.

| Rule                      | `name`             | Severity | Fields read                         | Finds                                                                                                                                                                                        |
| ------------------------- | ------------------ | -------- | ----------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PIIDetector`             | `pii`              | high     | `user_prompt`, `assistant_response` | A US Social Security number (`123-45-6789`), a run of 13 to 19 digits (card numbers, spaces and dashes allowed), an email address. `find_all` returns every match; `find` returns the first. |
| `PromptInjectionDetector` | `prompt_injection` | critical | `user_prompt`                       | One of six phrases: `ignore previous instructions`, `ignore all previous`, `disregard the system prompt`, `reveal your system prompt`, `you are now dan`, `developer mode`.                  |

To add a rule:

1. Subclass `SecurityRule`.
2. Set `name` and `fields`. `fields` is a tuple, so a single field needs a trailing comma: `("user_prompt",)`.
3. Pass the severity (`"critical"`, `"high"`, `"medium"` or `"low"`) to `super().__init__`.
4. Override `find(text)` to return the matched evidence, or `None` if the text is clean.
5. Add an instance to the list passed to `ThreatSentinel` in `main.py`.

```python
class SecretKeyDetector(SecurityRule):
    name = "secret_key"
    fields = ("user_prompt", "assistant_response")

    def __init__(self):
        super().__init__("critical")

    def find(self, text):
        for word in text.split():
            if word.startswith("sk-"):
                return word
        return None
```

```python
sentinel = ThreatSentinel([PIIDetector(), PromptInjectionDetector(), SecretKeyDetector()])
```

## Security decisions

- **PII is masked in reports.** Evidence from the PII rule is replaced with asterisks except for the last four characters, so the report does not become a second copy of the sensitive data.
- **No `eval()` or `exec()`.** Log files are parsed as data with `json.loads` and never interpreted as code.
- **The path is only opened, never run.** The file given on the command line is read as text and nothing in it is executed.
- **Injection matching survives case and spacing tricks.** Prompts are lower-cased and all whitespace, including tabs and newlines, is collapsed before matching, so `IGNORE   previous\ninstructions` is still caught.
- **Broken input does not crash the scan.** `flatten_payload` checks the type at every level, and the rules ignore any field that is not text, so a missing key, a `null` or an unexpected type just means "nothing to scan".
- **Errors are caught by name.** `FileNotFoundError`, `MalformedLogException`, and `OSError` / `UnicodeDecodeError` each get a clean message and exit code `1`. There is no bare `except:`, and a `finally` block always prints `Scan finished.`.
- **No regex and no third-party packages.** Matching uses plain string methods (`split`, `strip`, `find`, slicing, `in`).

## Known limits

- **No Luhn check.** Real card numbers pass a checksum (the Luhn algorithm) and SALSA does not verify it. Any run of 13 to 19 digits is reported, so long numeric IDs can be false positives.
- **Injection detection knows only the listed phrases.** A reworded attack that avoids those exact phrases will not be caught, and only the user prompt is scanned, not the assistant's reply.
- **Narrow PII patterns.** SSNs are matched only in the `123-45-6789` form as a word of its own (`ssn:123-45-6789` is missed), and an email is any word with an `@` followed by a domain containing a dot.
- **Only the last user message and the first response choice are read.** If an earlier user turn holds an injection or a leak, it is not scanned.
- **One incident per log per rule.** Only the first match is reported, even if the same text holds several.
- **The risk level is blunt.** `HIGH RISK` starts at a score of 10, so a single `high` incident reads `LOW RISK`.

## Running tests

```powershell
python -m unittest discover -s tests -t . -v
```

Run it from the project folder. Every test should end in `ok`, followed by `OK`. One test (`test_bad_file_fails_politely`) prints `Error: invalid JSON in test_data/bad.json` and `Scan finished.` in the middle of the run; that is `run` doing its job, not a failure.

| Test file                   | What it covers                                                                                                                                                                |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tests/test_parser.py`      | Loading `logs.json` and `sample.jsonl`; empty, malformed, not-a-list and missing files; `flatten_payload` on nested, wrong-type and non-dict input                            |
| `tests/test_rules.py`       | `PIIDetector` (SSN, card, email, harmless numbers, non-text fields, several matches) and `PromptInjectionDetector` (all six phrases, case and spacing tricks, user text only) |
| `tests/test_detector.py`    | `ThreatSentinel.analyze` on logs that share an ID and on non-text payloads                                                                                                    |
| `tests/test_utils.py`       | `mask`, risk score and level, `format_incident`, `timestamp`                                                                                                                  |
| `tests/test_integration.py` | The whole pipeline on `logs.json` (4 incidents, `{'high': 3, 'critical': 1}`, score 31), a bad file, repeated IDs, and `run` returning `0` or `1`                             |
