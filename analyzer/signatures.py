from dataclasses import dataclass


@dataclass
class SignatureMatch:
    offset: int
    name: str
    description: str


SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"\x7fELF", "ELF", "Unix/Linux executable or shared object"),
    (b"MZ", "PE/MZ", "DOS/Windows executable header"),
    (b"PK\x03\x04", "ZIP", "ZIP archive / compressed container"),
    (b"\x1f\x8b\x08", "GZIP", "GZIP compressed stream"),
    (b"\xfd7zXZ\x00", "XZ", "XZ compressed stream"),
    (b"BZh", "BZIP2", "BZIP2 compressed stream"),
    (b"hsqs", "SQUASHFS", "SquashFS filesystem image (little-endian)"),
    (b"sqsh", "SQUASHFS", "SquashFS filesystem image (big-endian)"),
    (b"070701", "CPIO", "CPIO archive (SVR4 / newc)"),
    (b"-----BEGIN ", "PEM", "PEM-encoded key or certificate block"),
    (b"%PDF-", "PDF", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG", "JPEG image"),
]


def scan_signatures(data: bytes) -> list[SignatureMatch]:
    matches: list[SignatureMatch] = []
    for magic, name, desc in SIGNATURES:
        start = 0
        while True:
            idx = data.find(magic, start)
            if idx == -1:
                break
            matches.append(SignatureMatch(offset=idx, name=name, description=desc))
            start = idx + len(magic)
    matches.sort(key=lambda m: m.offset)
    return matches