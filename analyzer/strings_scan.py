from dataclasses import dataclass
import re


@dataclass
class StringMatch:
    offset: int
    category: str  # SECRET | URL | IP | PATH
    value: str


ASCII_STRING_RE = re.compile(rb"[ -~]{4,}")
URL_RE = re.compile(r"https?://[^\s\"'<>]{4,}", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SECRET_RE = re.compile(
    r"(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|aws_secret_access_key|gsk_[A-Za-z0-9_]+)\s*[:=]\s*['\"]?[A-Za-z0-9_\-\./+=]{6,}|gsk_[A-Za-z0-9]{16,}|https?://[^:\s/@]+:[^@\s/]+@[^\s\"'<>]+",
    re.IGNORECASE,
)
PATH_RE = re.compile(
    r"(?:/etc/(?:passwd|shadow|sudoers|hosts)|/root/|/home/[^/\s]+/|\.ssh/|\.env\b|C:\\Users\\[^\\\s]+\\)",
    re.IGNORECASE,
)


def extract_ascii_strings(data: bytes, min_len: int = 4) -> list[tuple[int, str]]:
    results: list[tuple[int, str]] = []
    for match in ASCII_STRING_RE.finditer(data):
        text = match.group().decode("ascii", errors="ignore")
        if len(text) >= min_len:
            results.append((match.start(), text))
    return results


def scan_indicators(strings: list[tuple[int, str]]) -> list[StringMatch]:
    findings: list[StringMatch] = []
    seen: set[tuple[int, str, str]] = set()

    for offset, text in strings:
        for m in SECRET_RE.finditer(text):
            val = m.group(0)[:120]
            key = (offset, "SECRET", val)
            if key not in seen:
                seen.add(key)
                findings.append(StringMatch(offset=offset, category="SECRET", value=val))

        for m in URL_RE.finditer(text):
            val = m.group(0)[:120]
            key = (offset, "URL", val)
            if key not in seen:
                seen.add(key)
                findings.append(StringMatch(offset=offset, category="URL", value=val))

        for m in PATH_RE.finditer(text):
            val = m.group(0)[:120]
            key = (offset, "PATH", val)
            if key not in seen:
                seen.add(key)
                findings.append(StringMatch(offset=offset, category="PATH", value=val))

        for m in IPV4_RE.finditer(text):
            ip = m.group(0)
            octets = [int(x) for x in ip.split(".")]
            if all(0 <= o <= 255 for o in octets) and ip != "0.0.0.0":
                key = (offset, "IP", ip)
                if key not in seen:
                    seen.add(key)
                    findings.append(StringMatch(offset=offset, category="IP", value=ip))

    return findings