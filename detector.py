from utils import mask

class ThreatSentinel:
    def __init__(self, rules):
        self.rules = rules

    def analyze (self, logs):
        incidents = []
        seen = set()
        for index, log in enumerate(logs):
            for rule in self.rules:
                found = rule.evidence(log)
                if found is None:
                    continue
                key = (index, rule.name)
                if key in seen:
                    continue
                else:
                    seen.add(key)
                if rule.name == "pii":
                    found = mask(found)

                incidents.append(
                    {
                        "log_id": log["log_id"],
                        "rule": rule.name,
                        "severity": rule.severity,
                        "evidence": found,
                    }
                )
        return incidents

    def summary(self, incidents):
        counts = {}
        for incident in incidents:
            severity = incident["severity"]
            counts[severity] = counts.get(severity, 0) + 1
        return counts

            




                

        
        
                
            