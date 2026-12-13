import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path

from analyzer.entropy import analyze_entropy
from analyzer.signatures import scan_signatures
from analyzer.strings_scan import extract_ascii_strings, scan_indicators


def build_markdown_report(
    file_path: Path,
    size_bytes: int,
    sha256: str,
    overall_entropy: float,
    chunk_size: int,
    threshold: float,
    total_chunks: int,
    high_entropy_chunks: list,
    strings_count: int,
    signatures: list,
    indicators: list,
) -> str:
    lines = [
        f"# Firmware / Binary Inspection Report: `{file_path.name}`",
        "",
        "## Overview",
        f"- **Path:** `{file_path.resolve()}`",
        f"- **Size:** `{size_bytes}` bytes",
        f"- **SHA-256:** `{sha256}`",
        f"- **Overall Entropy:** `{overall_entropy} / 8.0`",
        f"- **ASCII Strings (>=5):** `{strings_count}`",
        f"- **High-Entropy Chunks (>={threshold}, size={chunk_size}):** `{len(high_entropy_chunks)} / {total_chunks}`",
        f"- **Signatures Found:** `{len(signatures)}`",
        f"- **Indicators Found:** `{len(indicators)}`",
        "",
        "## File Signatures",
    ]

    if signatures:
        for sig in signatures[:30]:
            lines.append(f"- `0x{sig.offset:08x}` — **{sig.name}**: {sig.description}")
    else:
        lines.append("- No known signatures detected.")

    lines.extend(["", "## High-Entropy Chunks"])
    if high_entropy_chunks:
        for ch in sorted(high_entropy_chunks, key=lambda x: x.entropy, reverse=True)[:15]:
            lines.append(f"- `0x{ch.offset:08x}` (`{ch.offset}`): size=`{ch.size}`, entropy=`{ch.entropy}`")
    else:
        lines.append("- No chunks above threshold.")

    lines.extend(["", "## Indicators"])
    if indicators:
        for item in indicators[:40]:
            lines.append(f"- **[{item.category}]** `0x{item.offset:08x}`: `{item.value}`")
    else:
        lines.append("- No suspicious indicators matched.")

    return "\n".join(lines) + "\n"


def inspect_file(
    path_str: str,
    chunk_size: int = 4096,
    threshold: float = 7.2,
    json_out: str | None = None,
    md_out: str | None = None,
) -> None:
    path = Path(path_str)
    if not path.exists() or not path.is_file():
        print(f"Файл не найден: {path}")
        return

    data = path.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    overall_entropy, chunks = analyze_entropy(data, chunk_size=chunk_size)
    high_entropy_chunks = [c for c in chunks if c.entropy >= threshold]
    strings = extract_ascii_strings(data, min_len=5)
    indicators = scan_indicators(strings)
    signatures = scan_signatures(data)

    print(f"File: {path.resolve()}")
    print(f"Size: {len(data)} bytes | SHA-256: {sha256}")
    print(f"Overall entropy: {overall_entropy} / 8.0")
    print(
        f"ASCII strings (>=5): {len(strings)} | "
        f"High-entropy chunks (>={threshold}, size={chunk_size}): {len(high_entropy_chunks)}/{len(chunks)} | "
        f"Signatures: {len(signatures)} | Indicators: {len(indicators)}\n"
    )

    print("=== File Signatures (Magic Bytes) ===")
    if signatures:
        for sig in signatures[:20]:
            print(f"  offset=0x{sig.offset:08x} | {sig.name:8} — {sig.description}")
    else:
        print("  Известных сигнатур заголовков/архивов не найдено.")

    print("\n=== Top High-Entropy Chunks ===")
    if high_entropy_chunks:
        for ch in sorted(high_entropy_chunks, key=lambda x: x.entropy, reverse=True)[:10]:
            print(f"  offset=0x{ch.offset:08x} ({ch.offset}) | size={ch.size} | entropy={ch.entropy}")
    else:
        print("  Блоков с высокой энтропией не найдено.")

    print("\n=== Suspicious Indicators ===")
    if indicators:
        for item in indicators[:25]:
            print(f"  [{item.category:6}] offset=0x{item.offset:08x}: {item.value}")
    else:
        print("  Подозрительных строк/ключей/IP/URL по базовым правилам не найдено.")

    if json_out:
        report = {
            "file": str(path.resolve()),
            "size_bytes": len(data),
            "sha256": sha256,
            "overall_entropy": overall_entropy,
            "chunk_size": chunk_size,
            "entropy_threshold": threshold,
            "high_entropy_chunks": [asdict(c) for c in high_entropy_chunks],
            "ascii_strings_count": len(strings),
            "signatures": [asdict(s) for s in signatures],
            "indicators": [asdict(i) for i in indicators],
        }
        out_path = Path(json_out)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nJSON-отчёт сохранён в: {out_path.resolve()}")

    if md_out:
        md_text = build_markdown_report(
            file_path=path,
            size_bytes=len(data),
            sha256=sha256,
            overall_entropy=overall_entropy,
            chunk_size=chunk_size,
            threshold=threshold,
            total_chunks=len(chunks),
            high_entropy_chunks=high_entropy_chunks,
            strings_count=len(strings),
            signatures=signatures,
            indicators=indicators,
        )
        md_path = Path(md_out)
        md_path.write_text(md_text, encoding="utf-8")
        print(f"Markdown-отчёт сохранён в: {md_path.resolve()}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Static analyzer for firmware and binary artifacts")
    parser.add_argument("file", help="Путь к анализируемому файлу")
    parser.add_argument("--chunk-size", type=int, default=4096, help="Размер блока для расчёта энтропии (по умолчанию 4096)")
    parser.add_argument("--threshold", type=float, default=7.2, help="Порог высокой энтропии (по умолчанию 7.2)")
    parser.add_argument("--json", dest="json_out", help="Сохранить отчёт в указанный JSON-файл")
    parser.add_argument("--md", dest="md_out", help="Сохранить отчёт в указанный Markdown-файл")
    args = parser.parse_args()

    inspect_file(
        path_str=args.file,
        chunk_size=args.chunk_size,
        threshold=args.threshold,
        json_out=args.json_out,
        md_out=args.md_out,
    )


if __name__ == "__main__":
    main()