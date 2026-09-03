from collections.abc import Iterator
from pathlib import Path


def iter_files(target: Path, recursive: bool = True) -> Iterator[Path]:
    if target.is_file():
        yield target
        return

    if not target.is_dir():
        return

    entries = target.rglob("*") if recursive else target.iterdir()

    for path in sorted(entries):
        if path.is_file():
            yield path
