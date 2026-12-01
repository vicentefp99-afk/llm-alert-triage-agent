"""Read-only tools the agent may call. None of them can change anything outside the process."""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"


@lru_cache
def _load(name: str):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


_IOC_PATTERNS = {
    "url": r"\bhttps?://[^\s\"'<>]+",
    "ipv4": r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
    "sha256": r"\b[a-fA-F0-9]{64}\b",
    "md5": r"\b[a-fA-F0-9]{32}\b",
    "domain": r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|top|xyz|ru|io|info|biz|online|site)\b",
}


def extract_iocs(text: str) -> dict:
    """Extract IPs, domains, URLs and hashes from free text."""
    found = {}
    for kind, pattern in _IOC_PATTERNS.items():
        values = sorted(set(re.findall(pattern, text, flags=re.IGNORECASE)))
        if values:
            found[kind] = values
    return found


def lookup_threat_intel(indicator: str) -> dict:
    """Look an indicator up in the local threat-intelligence feed."""
    entry = _load("threat_intel.json").get(indicator.lower())
    return entry or {"indicator": indicator, "known": False}


def map_to_attack(behaviour: str) -> list[dict]:
    """Map a behaviour description or command line to MITRE ATT&CK techniques by keyword."""
    text = behaviour.lower()
    hits = []
    for entry in _load("attack_map.json"):
        if any(k in text for k in entry["keywords"]):
            hits.append({"id": entry["id"], "name": entry["name"]})
    return hits


def get_asset_context(hostname: str) -> dict:
    """Return owner, criticality and role of a host from the asset inventory."""
    return _load("assets.json").get(hostname.upper(), {"hostname": hostname, "known": False})


REGISTRY = {
    "extract_iocs": extract_iocs,
    "lookup_threat_intel": lookup_threat_intel,
    "map_to_attack": map_to_attack,
    "get_asset_context": get_asset_context,
}

TOOL_SPECS = [
    {"name": "extract_iocs", "description": extract_iocs.__doc__,
     "input_schema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
    {"name": "lookup_threat_intel", "description": lookup_threat_intel.__doc__,
     "input_schema": {"type": "object", "properties": {"indicator": {"type": "string"}}, "required": ["indicator"]}},
    {"name": "map_to_attack", "description": map_to_attack.__doc__,
     "input_schema": {"type": "object", "properties": {"behaviour": {"type": "string"}}, "required": ["behaviour"]}},
    {"name": "get_asset_context", "description": get_asset_context.__doc__,
     "input_schema": {"type": "object", "properties": {"hostname": {"type": "string"}}, "required": ["hostname"]}},
]


def call(name: str, arguments: dict):
    if name not in REGISTRY:  # allowlist: the model cannot invent tools
        return {"error": f"unknown tool {name!r}"}
    try:
        return REGISTRY[name](**arguments)
    except TypeError as exc:
        return {"error": f"bad arguments for {name}: {exc}"}
