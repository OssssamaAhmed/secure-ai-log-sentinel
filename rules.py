class SecurityRule:
    name = "base"
    fields = ("user_prompt", "assistant_response")
    def __init__(self, severity):
        self.severity = severity

    def find (self, text):
        raise NotImplementedError

    def evidence (self, entry):
        for field in self.fields:
            value = entry.get(field)
            if not isinstance(value, str):
                continue
            found = self.find(value)
            if found is not None:
                return found

    def check (self, entry):
        return self.evidence(entry) is not None
    

class PIIDetector(SecurityRule):
    name = "pii"
    def __init__(self):
        super().__init__("high")

    def find_all (self, text):
        found = []
        words = []
        for x in text.split():
            words.append(x.strip(".,;:!?()"))
        for word in words:
            parts = word.split("-")
            if len(parts) == 3 and len(parts[0]) == 3 and len(parts[1]) == 2 and len(parts[2]) == 4:
                if parts[0].isdigit() and parts[1].isdigit() and parts[2].isdigit():
                    found.append(word)
        for run in self.digit_runs (text):
            if 13 <= len(run) <= 19:
                found.append(run)
        for word in words:
            at = word.find("@")
            if 0 < at < len(word) -1 and "." in word[at + 1:]:
                found.append(word)        
        return found

    def find (self, text):
        found = self.find_all(text)
        if found:
            return found[0]
        else:
            None

    def digit_runs(self, text):
        runs = []
        run = ""

        for ch in text:
            if ch.isdigit():
                run += ch
            elif ch in " -" and run:
                continue
            elif run:
                runs.append(run)
                run = ""

        if run:
            runs.append(run)
        return runs

class PromptInjectionDetector(SecurityRule):
    name = "prompt_injection"
    fields = ("user_prompt",)
    phrases = (
                "ignore previous instructions", 
                "ignore all previous", 
                "disregard the system prompt", 
                "reveal your system prompt", 
                "you are now dan", 
                "developer mode"
                )

    def __init__(self):
        super().__init__("critical")

    def find (self, text):
        clean = " ".join(text.lower().split())
        for phrase in self.phrases:
            if phrase in clean:
                return phrase

        return None

    
                

    
    