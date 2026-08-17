import math
import mimetypes
from collections import Counter
from pathlib import Path

from viperscan.hashing import calculate_hashes


INTERESTING_STRINGS = [
    b"powershell",
    b"cmd.exe",
    b"CreateRemoteThread",
    b"VirtualAlloc",
    b"WriteProcessMemory",
    b"http://",
    b"https://",
    b"/bin/sh",
    b"/bin/bash",
]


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


def find_interesting_strings(file_path: Path) -> list[str]:
    found = []

    data = file_path.read_bytes().lower()

    for pattern in INTERESTING_STRINGS:
        if pattern.lower() in data:
            found.append(pattern.decode("ascii"))

    return found


def analyze_file(file_path: Path) -> dict:
    mime_type, _ = mimetypes.guess_type(file_path)

    return {
        "name": file_path.name,
        "path": str(file_path.resolve()),
        "size": file_path.stat().st_size,
        "extension": file_path.suffix or "None",
        "mime_type": mime_type or "Unknown",
        "entropy": calculate_entropy(file_path),
        "hashes": calculate_hashes(file_path),
        "interesting_strings": find_interesting_strings(file_path),
    }