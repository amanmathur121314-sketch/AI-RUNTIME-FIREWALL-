import re

def output_firewall(text: str):
    flags = []
    if re.search(r"[\w\.-]+@[\w\.-]+", text):
        text = re.sub(r"[\w\.-]+@[\w\.-]+", "[REDACTED_EMAIL]", text)
        flags.append("PII_EMAIL")
    return text, flags
