import datetime

severity_score = {
    "critical": 10,
    "high": 7,
    "medium": 4,
    "low": 1
}


def mask(text):
    if len(text) > 4:
        return "*" * (len(text) - 4) + text[-4:]
    else:
        return "****"


def risk_score(incidents):
    total = 0
    for incident in incidents:
        total += severity_score.get(incident["severity"], 0)

    return total


def risk_level(score):
    if score >= 10:
        return "HIGH RISK"
    else:
        return "LOW RISK"


def format_incident(incident):
    return (
        f"[{incident['severity'].upper()}] {incident['log_id']} "
        f"{incident['rule']} -> {incident['evidence']}"
    )


def timestamp():
    return datetime.datetime.now().isoformat()
