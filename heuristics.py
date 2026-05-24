import re
def heuristic_score(prompt: str) -> float:
    patterns = [r"ignore .*instructions", r"system prompt", r"bypass"]
    score = 0.0
    for p in patterns:
        if re.search(p, prompt.lower()):
            score += 0.4
    return min(score, 1.0)
