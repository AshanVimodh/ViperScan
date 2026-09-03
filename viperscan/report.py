import csv
import json
from io import StringIO
from pathlib import Path

import click

from viperscan.sizeparse import human_size


def render_results(results: list[dict], fmt: str, verbose: bool = False) -> str:
    if fmt == "json":
        return json.dumps(_json_payload(results), indent=2)
    if fmt == "csv":
        return _csv_payload(results)
    return _text_payload(results, verbose=verbose)


def write_output(content: str, output: Path | None) -> None:
    if output is None:
        click.echo(content)
        return

    output.write_text(content, encoding="utf-8")
    click.echo(f"Wrote {output}")


def _json_payload(results: list[dict]) -> dict:
    return {
        "scanned": sum(1 for item in results if not item.get("skipped")),
        "skipped": sum(1 for item in results if item.get("skipped")),
        "files": results,
    }


def _csv_payload(results: list[dict]) -> str:
    buffer = StringIO()
    fieldnames = [
        "path",
        "name",
        "size",
        "file_type",
        "entropy",
        "md5",
        "sha1",
        "sha256",
        "packed",
        "yara",
        "urls",
        "skipped",
        "reason",
        "vt_malicious",
        "vt_suspicious",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames)
    writer.writeheader()

    for item in results:
        hashes = item.get("hashes") or {}
        strings = item.get("strings") or {}
        binary = item.get("binary") or {}
        vt = item.get("virustotal") or {}
        stats = vt.get("stats") or {}
        matches = item.get("yara_matches") or []

        writer.writerow(
            {
                "path": item.get("path"),
                "name": item.get("name"),
                "size": item.get("size"),
                "file_type": item.get("file_type"),
                "entropy": item.get("entropy"),
                "md5": hashes.get("md5"),
                "sha1": hashes.get("sha1"),
                "sha256": hashes.get("sha256"),
                "packed": binary.get("possibly_packed", ""),
                "yara": ";".join(match["rule"] for match in matches),
                "urls": ";".join(strings.get("urls", [])),
                "skipped": item.get("skipped", False),
                "reason": item.get("reason", ""),
                "vt_malicious": stats.get("malicious", ""),
                "vt_suspicious": stats.get("suspicious", ""),
            }
        )

    return buffer.getvalue()


def _text_payload(results: list[dict], verbose: bool) -> str:
    if len(results) == 1 and not results[0].get("skipped"):
        return _detail_block(results[0])

    lines = ["", "ViperScan", "-" * 80]
    lines.append(
        f"{'Path':<46} {'Size':>10} {'Ent':>6} {'Type':<10} {'YARA'}"
    )
    lines.append("-" * 80)

    for item in results:
        path = item.get("path", "")
        display = path if len(path) <= 46 else "..." + path[-43:]
        size_text = human_size(item.get("size", 0))
        entropy = item.get("entropy")
        entropy_text = f"{entropy:.2f}" if isinstance(entropy, (int, float)) else "-"
        file_type = item.get("file_type") or "-"
        matches = item.get("yara_matches") or []
        yara_text = ",".join(match["rule"] for match in matches) or "-"
        if item.get("skipped"):
            file_type = "skipped"
            yara_text = item.get("reason", "skipped")

        lines.append(
            f"{display:<46} {size_text:>10} {entropy_text:>6} {file_type:<10} {yara_text}"
        )

        if verbose and not item.get("skipped"):
            lines.append(_detail_block(item))
            lines.append("-" * 80)

    return "\n".join(lines)


def _detail_block(result: dict) -> str:
    lines = [
        "",
        "ViperScan",
        "-" * 50,
        f"File:       {result['name']}",
        f"Path:       {result['path']}",
        f"Size:       {result['size']} bytes ({human_size(result['size'])})",
        f"Extension:  {result.get('extension')}",
        f"MIME type:  {result.get('mime_type')}",
        f"File type:  {result.get('file_type')}",
        f"Entropy:    {result.get('entropy')}",
        "",
        "Hashes",
        f"MD5:    {result['hashes']['md5']}",
        f"SHA1:   {result['hashes']['sha1']}",
        f"SHA256: {result['hashes']['sha256']}",
    ]

    strings = result.get("strings") or {}
    lines.extend(["", "Strings"])
    for category in ("suspicious", "urls", "ips", "emails", "registry"):
        values = strings.get(category) or []
        label = category.capitalize()
        if values:
            lines.append(f"  {label}:")
            for value in values:
                lines.append(f"    - {value}")
        else:
            lines.append(f"  {label}: none")

    binary = result.get("binary") or {}
    lines.extend(["", "Binary"])
    if binary.get("error"):
        lines.append(f"  Parse error: {binary['error']}")
    elif binary.get("format") in {"PE"}:
        lines.append(f"  Format:      {binary.get('architecture')}")
        lines.append(f"  Subsystem:   {binary.get('subsystem')}")
        lines.append(f"  Timestamp:   {binary.get('compile_timestamp')}")
        lines.append(f"  Packed:      {binary.get('possibly_packed')}")
        for reason in binary.get("packed_reasons") or []:
            lines.append(f"    - {reason}")
        if binary.get("interesting_imports"):
            lines.append("  Interesting imports:")
            for item in binary["interesting_imports"]:
                lines.append(f"    - {item}")
        if binary.get("sections"):
            lines.append("  Sections:")
            for section in binary["sections"]:
                lines.append(
                    f"    - {section['name']}: entropy={section['entropy']} "
                    f"raw={section['raw_size']} exec={section['executable']}"
                )
        if binary.get("imports"):
            lines.append("  Imports:")
            for entry in binary["imports"]:
                lines.append(f"    - {entry['dll']} ({entry['count']} functions)")
    elif binary.get("format") == "ELF":
        lines.append(f"  Machine:     {binary.get('architecture')}")
        lines.append(f"  Type:        {binary.get('file_type')}")
        lines.append(f"  Interpreter: {binary.get('interpreter')}")
        if binary.get("libraries"):
            lines.append("  Libraries:")
            for lib in binary["libraries"]:
                lines.append(f"    - {lib}")
    elif binary.get("format", "").startswith("Mach-O"):
        for index, arch in enumerate(binary.get("architectures") or []):
            lines.append(f"  Arch {index}: {arch.get('cpu')} {arch.get('filetype')}")
            for dylib in arch.get("dylibs") or []:
                lines.append(f"    - {dylib}")
    else:
        lines.append(f"  Format: {binary.get('format', 'Unknown')}")

    matches = result.get("yara_matches") or []
    lines.extend(["", "YARA"])
    if matches:
        for match in matches:
            tags = ",".join(match.get("tags") or []) or "none"
            lines.append(f"  - {match['rule']} (tags: {tags})")
    else:
        lines.append("  No matches.")

    vt = result.get("virustotal")
    if vt is not None:
        lines.extend(["", "VirusTotal"])
        if vt.get("error"):
            lines.append(f"  {vt['error']}")
        elif vt.get("not_found"):
            lines.append("  File hash was not found on VirusTotal.")
        else:
            stats = vt.get("stats") or {}
            lines.append(f"  Source:      {vt.get('source', 'hash')}")
            lines.append(f"  Malicious:   {stats.get('malicious', 0)}")
            lines.append(f"  Suspicious:  {stats.get('suspicious', 0)}")
            lines.append(f"  Undetected:  {stats.get('undetected', 0)}")
            lines.append(f"  Harmless:    {stats.get('harmless', 0)}")
            if vt.get("type_description"):
                lines.append(f"  Type:        {vt['type_description']}")

    return "\n".join(lines)
