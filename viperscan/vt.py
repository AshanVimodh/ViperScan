import requests


VT_URL = "https://www.virustotal.com/api/v3/files"


def lookup_hash(file_hash: str, api_key: str):
    headers = {
        "x-apikey": api_key,
    }

    response = requests.get(
        f"{VT_URL}/{file_hash}",
        headers=headers,
        timeout=15,
    )

    if response.status_code == 404:
        return None

    response.raise_for_status()

    data = response.json()

    attributes = data["data"]["attributes"]

    return {
        "stats": attributes.get("last_analysis_stats", {}),
        "meaningful_name": attributes.get("meaningful_name"),
        "type_description": attributes.get("type_description"),
    }