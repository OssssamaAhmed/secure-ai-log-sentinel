import sys
from parser import MalformedLogException, LogParser
from detector import ThreatSentinel
from rules import PromptInjectionDetector, PIIDetector
from utils import risk_score, format_incident, risk_level

def run(path):
    try:
        parser = LogParser(path)
        logs = parser.parse()
        sentinel = ThreatSentinel([
                                    PIIDetector(), 
                                    PromptInjectionDetector()
                                                             ])
        incidents = sentinel.analyze(logs)

        print(f"SALSA scan: {path}")
        print(f"Logs scanned: {len(logs)} | Skipped: {parser.skipped}")
        for incident in incidents:
            print(format_incident(incident))
        print(f"Totals: {sentinel.summary(incidents)}")
        score = risk_score(incidents)
        print(f"Risk score: {score} ({risk_level(score)})")
        return 0
    except FileNotFoundError:
        print (f"Error: file not found: {path}")
        return 1
    except MalformedLogException as err:
        print (f"Error: {err}")
        return 1
    except (OSError, UnicodeDecodeError) as err:
        print (f"Error: {err}")
        return 1
    finally:
        print("Scan finished.")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        path = sys.argv[1]
    else:
        path = "test_data/logs.json"

    sys.exit(run(path))
    


