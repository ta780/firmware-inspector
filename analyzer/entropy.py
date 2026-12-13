from dataclasses import dataclass
import math


@dataclass
class EntropyChunk:
    offset: int
    size: int
    entropy: float


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def analyze_entropy(data: bytes, chunk_size: int = 4096) -> tuple[float, list[EntropyChunk]]:
    overall = shannon_entropy(data)
    chunks: list[EntropyChunk] = []
    for offset in range(0, len(data), chunk_size):
        block = data[offset : offset + chunk_size]
        chunks.append(
            EntropyChunk(
                offset=offset,
                size=len(block),
                entropy=shannon_entropy(block),
            )
        )
    return overall, chunks