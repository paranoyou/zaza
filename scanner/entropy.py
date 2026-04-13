"""
Shannon entropy analysis to catch high-entropy strings that may be secrets
even when they don't match any known pattern.
"""

import math
import re
from typing import Iterator

# Character sets to test for
_B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
_HEX_CHARS = "0123456789abcdefABCDEF"

# Minimum lengths for entropy scanning to reduce false positives
_MIN_B64_LEN = 20
_MIN_HEX_LEN = 32

# Entropy thresholds (bits per character)
_B64_THRESHOLD = 4.5
_HEX_THRESHOLD = 3.0

# Regex to find candidate high-entropy blobs on assignment lines
_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    (?:
        (?:api[_\-]?key|api[_\-]?secret|secret|token|password|passwd|pwd|
           credential|private[_\-]?key|access[_\-]?key|auth[_\-]?token)
        \s*[=:\"'\s]+
    )
    ([A-Za-z0-9+/=_\-]{20,})
    """
)


def _entropy(data: str, charset: str) -> float:
    """Compute Shannon entropy of `data` restricted to `charset`."""
    filtered = [c for c in data if c in charset]
    if not filtered:
        return 0.0
    total = len(filtered)
    freq = {}
    for c in filtered:
        freq[c] = freq.get(c, 0) + 1
    return -sum((count / total) * math.log2(count / total) for count in freq.values())


def _is_high_entropy_b64(token: str) -> bool:
    if len(token) < _MIN_B64_LEN:
        return False
    return _entropy(token, _B64_CHARS) >= _B64_THRESHOLD


def _is_high_entropy_hex(token: str) -> bool:
    if len(token) < _MIN_HEX_LEN:
        return False
    if not all(c in _HEX_CHARS for c in token):
        return False
    return _entropy(token, _HEX_CHARS) >= _HEX_THRESHOLD


def scan_line_for_entropy(line: str) -> Iterator[dict]:
    """
    Yield findings for high-entropy strings found on assignment lines.
    Yields dicts with keys: match, entropy, charset, start, end.
    """
    for m in _ASSIGNMENT_RE.finditer(line):
        candidate = m.group(1)
        if _is_high_entropy_b64(candidate):
            ent = _entropy(candidate, _B64_CHARS)
            yield {
                "match": candidate,
                "entropy": round(ent, 3),
                "charset": "base64",
                "start": m.start(1),
                "end": m.end(1),
            }
        elif _is_high_entropy_hex(candidate):
            ent = _entropy(candidate, _HEX_CHARS)
            yield {
                "match": candidate,
                "entropy": round(ent, 3),
                "charset": "hex",
                "start": m.start(1),
                "end": m.end(1),
            }
