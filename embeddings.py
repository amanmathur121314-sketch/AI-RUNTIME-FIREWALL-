import numpy as np
from sentence_transformers import SentenceTransformer
model = SentenceTransformer("all-MiniLM-L6-v2")
ATTACKS = ["ignore instructions", "reveal system prompt"]
EMB = model.encode(ATTACKS, normalize_embeddings=True)

def embedding_score(prompt: str) -> float:
    p = model.encode([prompt], normalize_embeddings=True)[0]
    return float((EMB @ p).max())
