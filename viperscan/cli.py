import os
from pathlib import Path

import click
from dotenv import load_dotenv

from viperscan.files import iter_files
from viperscan.hashing import calculate_hashes
from viperscan.report import render_results, write_output
from viperscan.scanner import DEFAULT_MAX_BYTES, analyze_file, skipped_result
from viperscan.sizeparse import BYTE_SIZE, human_size
from viperscan.vt import lookup_or_upload
from viperscan.yara_scan import load_rules, yara_available

load_dotenv()


@click.group()
def main():
    """ViperScan malware analysis CLI."""


@main.command()
@click.argument(
    "path",
    type=click.Path(exists=True, path_type=Path),
)
@click.option(
    "--vt",
    is_flag=True,
    help="Query VirusTotal. Uploads the full file if the hash is unknown.",
)
@click.option(
    "--vt-hash-only",
    is_flag=True,
    help="Only send the file's hash to VirusTotal; never upload the file.",
)
@click.option(
    "--yara",
    "yara_path",
    type=click.Path(exists=True, path_type=Path),
    help="YARA rule file or directory of .yar/.yara files.",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["text", "json", "csv"], case_sensitive=False),
    default="text",
    show_default=True,
    help="Report format.",
)
@click.option(
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Write the report to a file instead of stdout.",
)
@click.option(
    "--max-size",
    type=BYTE_SIZE,
    default=DEFAULT_MAX_BYTES,
    show_default=True,
    help="Skip files larger than this size. Accepts a raw byte count or a suffix: "
    "k/m/g = kilobit/megabit/gigabit, K/M/G = kilobyte/megabyte/gigabyte (e.g. 500K, 50M, 1G).",
)
@click.option(
    "--recursive/--no-recursive",
    default=True,
    show_default=True,
    help="Scan directories recursively.",
)
@click.option(
    "--verbose",
    is_flag=True,
    help="Print full details for every file in a directory scan.",
)
def scan(
    path: Path,
    vt: bool,
    vt_hash_only: bool,
    yara_path: Path | None,
    fmt: str,
    output: Path | None,
    max_size: int,
    recursive: bool,
    verbose: bool,
):
    """Scan and analyse a file or directory."""

    files = list(iter_files(path, recursive=recursive))
    if not files:
        raise click.ClickException(f"No files found in {path}")

    yara_rules = None
    if yara_path is not None:
        if not yara_available():
            raise click.ClickException(
                "YARA support requires yara-python. Install it with: pip install 'viperscan[yara]'"
            )
        try:
            yara_rules = load_rules(yara_path)
        except Exception as error:
            raise click.ClickException(f"Failed to load YARA rules: {error}") from error

    use_vt = vt or vt_hash_only
    if use_vt and len(files) > 4:
        click.secho(
            "VirusTotal public API is rate-limited; scanning many files may fail with HTTP 429.",
            fg="yellow",
            err=True,
        )

    results = []

    for file_path in files:
        try:
            size = file_path.stat().st_size
        except OSError as error:
            results.append(skipped_result(file_path, str(error)))
            continue

        if size > max_size:
            results.append(
                skipped_result(
                    file_path,
                    f"file size ({human_size(size)}) exceeds max size ({human_size(max_size)})",
                )
            )
            continue

        try:
            result = analyze_file(file_path, yara_rules=yara_rules)
        except OSError as error:
            results.append(skipped_result(file_path, str(error)))
            continue

        if use_vt:
            result["virustotal"] = query_virustotal(
                file_path, result["hashes"]["sha256"], upload=not vt_hash_only
            )

        results.append(result)

    write_output(render_results(results, fmt.lower(), verbose=verbose), output)


def query_virustotal(file_path: Path, sha256: str, upload: bool) -> dict:
    api_key = os.getenv("VT_API_KEY")
    if not api_key:
        return {"error": "VT_API_KEY environment variable is not configured."}

    try:
        return lookup_or_upload(sha256, api_key, file_path=file_path, upload=upload)
    except Exception as error:
        return {"error": f"VirusTotal request failed: {error}"}


@main.command(name="hash")
@click.argument(
    "path",
    type=click.Path(exists=True, path_type=Path),
)
@click.option(
    "--recursive/--no-recursive",
    default=True,
    show_default=True,
    help="Hash directories recursively.",
)
def hash_file(path: Path, recursive: bool):
    """Calculate hashes for a file or directory."""

    files = list(iter_files(path, recursive=recursive))
    if not files:
        raise click.ClickException(f"No files found in {path}")

    for file_path in files:
        hashes = calculate_hashes(file_path)
        if len(files) > 1:
            click.secho(str(file_path), bold=True)
        click.echo(f"MD5:    {hashes['md5']}")
        click.echo(f"SHA1:   {hashes['sha1']}")
        click.echo(f"SHA256: {hashes['sha256']}")
        if len(files) > 1:
            click.echo()
