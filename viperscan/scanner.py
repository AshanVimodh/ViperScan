import math
import mimetypes
from collections import Counter
from pathlib import Path

from viperscan.binary import analyze_binary, detect_format
from viperscan.hashing import calculate_hashes
from viperscan.strings import extract_strings
from viperscan.yara_scan import scan_file as scan_yara

DEFAULT_MAX_BYTES = 32 * 1024 * 1024


def calculate_entropy(file_path: Path) -> float:
    frequencies = Counter()
    total_bytes = 0

    with file_path.open("rb") as file:
        while chunk := file.read(8192):
            frequencies.update(chunk)
            total_bytes += len(chunk)

    if total_bytes == 0:
        return 0.0

    entropy = 0.0

    for count in frequencies.values():
        probability = count / total_bytes
        entropy -= probability * math.log2(probability)

    return entropy


def analyze_file(file_path: Path, yara_rules=None) -> dict:
    mime_type, _ = mimetypes.guess_type(file_path)

    result = {
        "name": file_path.name,
        "path": str(file_path.resolve()),
        "size": file_path.stat().st_size,
        "extension": file_path.suffix or "None",
        "mime_type": mime_type or "Unknown",
        "file_type": detect_format(file_path),
        "entropy": round(calculate_entropy(file_path), 2),
        "hashes": calculate_hashes(file_path),
        "strings": extract_strings(file_path),
        "binary": analyze_binary(file_path),
        "yara_matches": [],
        "skipped": False,
    }

    if yara_rules is not None:
        result["yara_matches"] = scan_yara(file_path, yara_rules)

    return result


def skipped_result(file_path: Path, reason: str) -> dict:
    return {
        "name": file_path.name,
        "path": str(file_path.resolve()),
        "size": file_path.stat().st_size if file_path.exists() else 0,
        "skipped": True,
        "reason": reason,
    }
