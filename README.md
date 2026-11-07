# SALSA — Secure AI Log Sentinel

## What SALSA does

Every prompt and reply an AI assistant handles is written to a log, and those logs quietly collect trouble: customers paste Social Security numbers and card numbers into chats, assistants echo email addresses back, and attackers hide instructions like "ignore previous instructions" inside ordinary-looking prompts. SALSA reads a file of AI chat logs, scans every entry with a set of security rules, and prints one line per incident with the log ID, the rule that fired, its severity and the evidence. Sensitive evidence is masked so the report itself does not leak the data it found. It finishes with a count per severity and an overall risk score.

## Setup

SALSA uses only the Python standard library, so there are no third-party packages to install. It was developed on Python 3.13.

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

The input is a JSON list (or a `.jsonl` file with one entry per line) of chat-completion style logs: each entry has an `id`, a `request.messages` list and a `response.choices[0].message.content`. Entries that are not valid objects are skipped and counted.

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
Scan finished
```

## Architecture

```
main.py → LogParser → flatten_payload → ThreatSentinel → [PIIDetector, PromptInjectionDetector] → report
```

`LogParser` loads the file, `flatten_payload` reduces each nested log entry to `log_id`, `user_prompt` and `assistant_response`, and `ThreatSentinel` runs every rule over every entry. `main.py` formats the incidents and the risk score into the report.

| File | Responsibility |
| --- | --- |
| `main.py` | Command-line entry point, builds the report |
| `parser.py` | `LogParser`, `flatten_payload`, `MalformedLogException` |
| `detector.py` | `ThreatSentinel`: runs the rules, de-duplicates and masks incidents |
| `rules.py` | `SecurityRule` base class, `PIIDetector`, `PromptInjectionDetector` |
| `utils.py` | Masking, risk score and level, incident formatting |

## The Rules Engine

Each rule is its own class that subclasses `SecurityRule`. A rule owns everything specific to it: its name, which log fields it reads, its severity and its detection logic. `ThreatSentinel` knows none of that. It just calls `rule.evidence(log)` on whatever list of rules it is given, so a new rule never requires changing the sentinel.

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

## Known limits

- **No Luhn check.** Real card numbers pass a checksum (the Luhn algorithm) and SALSA does not verify it. Any run of 13 to 19 digits is reported, so long numeric IDs can be false positives.
- **Injection detection knows only the listed phrases.** A reworded attack that avoids those exact phrases will not be caught, and only the user prompt is scanned, not the assistant's reply.
- **Narrow PII patterns.** SSNs are matched only in the `123-45-6789` form, and an email is any word with an `@` followed by a domain containing a dot.

## Running tests

```powershell
python -m unittest discover -s tests -t . -v
```
