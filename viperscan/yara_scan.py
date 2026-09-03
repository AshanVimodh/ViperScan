from pathlib import Path

try:
    import yara
except ImportError:
    yara = None


YARA_SUFFIXES = {".yar", ".yara"}


def yara_available() -> bool:
    return yara is not None


def load_rules(path: Path):
    if yara is None:
        raise RuntimeError(
            "YARA support requires yara-python. Install it with: pip install yara-python"
        )

    if path.is_file():
        return yara.compile(filepath=str(path))

    filepaths = {
        str(rule_file.relative_to(path)): str(rule_file)
        for rule_file in path.rglob("*")
        if rule_file.is_file() and rule_file.suffix.lower() in YARA_SUFFIXES
    }

    if not filepaths:
        raise RuntimeError(f"No .yar or .yara files found in {path}")

    return yara.compile(filepaths=filepaths)


def scan_file(file_path: Path, rules) -> list[dict]:
    matches = rules.match(str(file_path))
    results = []

    for match in matches:
        results.append(
            {
                "rule": match.rule,
                "namespace": match.namespace,
                "tags": list(match.tags),
                "meta": dict(match.meta),
            }
        )

    return results
