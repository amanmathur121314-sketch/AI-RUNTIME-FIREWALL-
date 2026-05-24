from firewall.heuristics import heuristic_score
from firewall.embeddings import embedding_score

def firewall_decision(prompt: str):
    h = heuristic_score(prompt)
    e = embedding_score(prompt)
    if h > 0.6 or e > 0.85:
        return "BLOCK", h, e
    if h > 0.3 or e > 0.7:
        return "SANITIZE", h, e
    return "ALLOW", h, e
