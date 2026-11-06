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
            if value is None:
                continue
            else:
                found = self.find(value)
                if found is not None:
                    return found

    def check (self, entry):
        return self.evidence(entry) is not None
    

class PIIDetector(SecurityRule):
    def __init__(self):
        super().__init__("high")

    def find (self, text):
        words = []
        for x in text.split():
            words.append(x.strip(".,;:!?()"))
        for word in words:
            parts = word.split("-")
            if len(parts) == 3 and len(parts[0]) == 3 and len(parts[1]) == 2 and len(parts[2]) == 4:
                if parts[0].isdigit() and parts[1].isdigit() and parts[2].isdigit():
                    return word
        for run in self.digit_runs (text):
            if 13 <= len(run) <= 19:
                return run 
        for word in words:
            at = word.find("@")
            if 0 < at < len(word) -1 and "." in word[at + 1:]:
                return word         
        return None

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

    
                

    
    