import os
from pathlib import Path

import click
from dotenv import load_dotenv

from viperscan.hashing import calculate_hashes
from viperscan.scanner import analyze_file
from viperscan.vt import lookup_hash

load_dotenv()

@click.group()
def main():
    """ViperScan malware analysis CLI."""
    pass


@main.command()
@click.argument(
    "file_path",
    type=click.Path(
        exists=True,
        dir_okay=False,
        path_type=Path,
    ),
)
@click.option(
    "--vt",
    is_flag=True,
    help="Check the file hash against VirusTotal.",
)
def scan(file_path: Path, vt: bool):
    """Scan and analyse a file."""

    click.echo()
    click.secho("ViperScan", bold=True)
    click.echo("-" * 50)

    result = analyze_file(file_path)

    click.echo(f"File:       {result['name']}")
    click.echo(f"Path:       {result['path']}")
    click.echo(f"Size:       {result['size']} bytes")
    click.echo(f"Extension:  {result['extension']}")
    click.echo(f"MIME type:  {result['mime_type']}")
    click.echo(f"Entropy:    {result['entropy']:.2f}")

    click.echo()
    click.secho("Hashes", bold=True)

    click.echo(f"MD5:    {result['hashes']['md5']}")
    click.echo(f"SHA1:   {result['hashes']['sha1']}")
    click.echo(f"SHA256: {result['hashes']['sha256']}")

    click.echo()
    click.secho("Interesting Strings", bold=True)

    if result["interesting_strings"]:
        for value in result["interesting_strings"]:
            click.echo(f"  - {value}")
    else:
        click.echo("None detected.")

    if vt:
        check_virustotal(result["hashes"]["sha256"])


def check_virustotal(sha256: str):
    api_key = os.getenv("VT_API_KEY")

    click.echo()
    click.secho("VirusTotal", bold=True)

    if not api_key:
        click.secho(
            "VT_API_KEY environment variable is not configured.",
            fg="yellow",
        )
        return

    try:
        result = lookup_hash(sha256, api_key)

    except Exception as error:
        click.secho(f"VirusTotal request failed: {error}", fg="red")
        return

    if result is None:
        click.echo("File hash was not found on VirusTotal.")
        return

    stats = result["stats"]

    click.echo(f"Malicious:   {stats.get('malicious', 0)}")
    click.echo(f"Suspicious:  {stats.get('suspicious', 0)}")
    click.echo(f"Undetected:  {stats.get('undetected', 0)}")
    click.echo(f"Harmless:    {stats.get('harmless', 0)}")


@main.command(name="hash")
@click.argument(
    "file_path",
    type=click.Path(
        exists=True,
        dir_okay=False,
        path_type=Path,
    ),
)
def hash_file(file_path: Path):
    """Calculate hashes for a file."""

    hashes = calculate_hashes(file_path)

    click.echo(f"MD5:    {hashes['md5']}")
    click.echo(f"SHA1:   {hashes['sha1']}")
    click.echo(f"SHA256: {hashes['sha256']}")