import time
from pathlib import Path

import requests

VT_FILES_URL = "https://www.virustotal.com/api/v3/files"
VT_ANALYSES_URL = "https://www.virustotal.com/api/v3/analyses"
VT_UPLOAD_MAX_BYTES = 32 * 1024 * 1024


def lookup_hash(file_hash: str, api_key: str) -> dict | None:
    response = requests.get(
        f"{VT_FILES_URL}/{file_hash}",
        headers=_headers(api_key),
        timeout=15,
    )

    if response.status_code == 404:
        return None

    response.raise_for_status()
    return _file_result(response.json())


def upload_file(file_path: Path, api_key: str) -> str:
    size = file_path.stat().st_size
    if size > VT_UPLOAD_MAX_BYTES:
        raise RuntimeError(
            f"File is {size} bytes; VirusTotal public uploads are limited to 32 MB."
        )

    with file_path.open("rb") as file:
        response = requests.post(
            VT_FILES_URL,
            headers=_headers(api_key),
            files={"file": (file_path.name, file)},
            timeout=60,
        )

    response.raise_for_status()
    return response.json()["data"]["id"]


def wait_for_analysis(analysis_id: str, api_key: str, timeout: int = 90) -> dict:
    deadline = time.time() + timeout

    while time.time() < deadline:
        response = requests.get(
            f"{VT_ANALYSES_URL}/{analysis_id}",
            headers=_headers(api_key),
            timeout=15,
        )
        response.raise_for_status()
        payload = response.json()["data"]["attributes"]

        if payload.get("status") == "completed":
            return {
                "stats": payload.get("stats", {}),
                "status": "completed",
                "source": "upload",
            }

        time.sleep(3)

    raise TimeoutError("VirusTotal analysis did not complete in time.")


def lookup_or_upload(
    sha256: str,
    api_key: str,
    file_path: Path | None = None,
    upload: bool = False,
) -> dict:
    result = lookup_hash(sha256, api_key)
    if result is not None:
        result["source"] = "hash"
        return result

    if not upload:
        return {"not_found": True, "source": "hash"}

    if file_path is None:
        raise RuntimeError("A file path is required to upload to VirusTotal.")

    analysis_id = upload_file(file_path, api_key)
    return wait_for_analysis(analysis_id, api_key)


def _headers(api_key: str) -> dict[str, str]:
    return {"x-apikey": api_key}


def _file_result(payload: dict) -> dict:
    attributes = payload["data"]["attributes"]
    return {
        "stats": attributes.get("last_analysis_stats", {}),
        "meaningful_name": attributes.get("meaningful_name"),
        "type_description": attributes.get("type_description"),
        "not_found": False,
    }
