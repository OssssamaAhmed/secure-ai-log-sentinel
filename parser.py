import json

class MalformedLogException(Exception):
    pass

class LogParser:
    total_loaded = 0
    def __init__ (self, path):
        self.path = path
        self.skipped = 0

    def load_json(self):
        with open (self.path, encoding="utf-8-sig") as f:
            text = f.read()

        if not text.strip():
            return []

        try:
            data = json.loads(text)

        except json.JSONDecodeError:
            raise MalformedLogException (f"invalid json in {self.path}")

        if not isinstance(data, list):
            raise MalformedLogException(f"expected a list of logs in {self.path}")
        return data

    def load_jsonl (self):
        clean_logs = []
        with open (self.path, encoding="utf-8-sig") as f:
            for num, line in enumerate(f, start=1): 
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                    clean_logs.append(item)
                except json.JSONDecodeError:
                    self.skipped += 1
                    continue
        return clean_logs

    def parse (self):
        if self.path.endswith("jsonl"):
            raw = self.load_jsonl()
        else:
            raw = self.load_json()

        clean = []
        for item in raw:
            flat = flatten_payload(item)
            if flat is None:
                self.skipped += 1
                continue
            else:
                clean.append(flat)

        LogParser.total_loaded += len(clean)
        return clean
            
def content_to_text (content):
    if isinstance (content, str):
        return content
    if isinstance (content, list):
        parts = []
        for item in content:
            if isinstance (item, str):
                parts.append(item)
            elif isinstance (item, dict) and isinstance (item.get("text"), str):
                parts.append(item["text"])
        if parts:
            return "\n".join(parts)

        return None

def flatten_payload(entry):
    if not isinstance(entry, dict):
        return None
    log_id = entry.get("id", "unknown")
    request = entry.get("request")
    if not isinstance(request, dict):
        request = {}
    messages = request.get ("messages")
    if not isinstance(messages, list):
        messages = []
    user_prompt = None
    for message in messages:
        if isinstance (message, dict) and message.get("role") == "user":
            user_prompt = content_to_text(message.get("content"))
    answer = None
    response = entry.get("response")
    if isinstance (response, dict):
        choices = response.get("choices")
        if isinstance (choices, list) and choices:
            first = choices[0]
            if isinstance (first, dict):
                message = first.get ("message")
                if isinstance (message, dict):
                    answer = content_to_text(message.get("content"))
    return {
        "log_id": log_id,
        "user_prompt": user_prompt,
        "assistant_response": answer
    }








        

        

