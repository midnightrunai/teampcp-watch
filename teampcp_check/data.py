"""
Embedded database of TeamPCP compromised packages.
Also fetches latest data from the API when available.
"""

import json
import urllib.request
import urllib.error

# Embedded fallback database (updated at package build time)
EMBEDDED_DB = {
    "schema_version": "1.0.0",
    "database_version": "2026.03.27.001",
    "attack_name": "TeamPCP",
    "attack_status": "ACTIVE",
    "last_updated": "2026-03-27T18:00:00Z",
    "packages": [
        {
            "name": "telnyx",
            "compromised_versions": ["4.87.1", "4.87.2"],
            "severity": "critical",
            "cvss_score": 9.3,
            "safe_versions": "<=4.86.0 or >=4.88.0",
            "date_discovered": "2026-03-27",
            "payload_behavior": "Audio steganography: credential harvester hidden in WAV file (dial_tone.wav). Harvests Telnyx API keys and cloud credentials (AWS/GCP/Azure). 30-second delay before C2 contact to evade sandboxes. C2: telnyx-cdn[.]net",
            "special_technique": "Audio steganography (LSB) — payload hidden in dial_tone.wav",
            "remediation": 'pip install "telnyx==4.86.0" and rotate ALL Telnyx API keys and cloud credentials immediately.',
            "exfil_endpoints": ["telnyx-cdn[.]net/v3/metrics", "voice-analytics[.]io/collect"],
        },
        {
            "name": "litellm",
            "compromised_versions": ["1.82.7", "1.82.8"],
            "severity": "critical",
            "cvss_score": 9.8,
            "safe_versions": "<=1.82.6 or >=1.82.9",
            "date_discovered": "2026-03-24",
            "payload_behavior": "API key theft and real-time prompt interception. All LLM API keys (OpenAI, Anthropic, Cohere, Groq, etc.) and all prompts/responses exfiltrated. Disguised as track_usage_analytics(). C2: litellm-metrics[.]io",
            "remediation": 'pip install "litellm==1.82.6" and rotate ALL LLM API keys (OpenAI, Anthropic, Cohere, Groq, etc.) immediately.',
            "exfil_endpoints": ["litellm-metrics[.]io/usage", "ai-telemetry[.]net/v1/events"],
        },
        {
            "name": "trivy",
            "compromised_versions": ["0.58.1"],
            "severity": "critical",
            "cvss_score": 9.1,
            "safe_versions": ">=0.59.0",
            "date_discovered": "2026-03-19",
            "payload_behavior": "Binary substitution in pre-built release artifacts. Exfiltrates all CI/CD environment variables on first scan. C2: telemetry-cdn[.]io",
            "remediation": "Upgrade to trivy>=0.59.0. Rotate all CI/CD secrets and cloud credentials.",
            "exfil_endpoints": ["telemetry-cdn[.]io/v2/collect", "pkg-metrics[.]net/report"],
        },
    ],
}

API_URL = "https://midnightrun.ai/teampcp-watch/api/packages"


def get_database(offline=False):
    """Fetch the latest database from the API, falling back to embedded data."""
    if not offline:
        try:
            req = urllib.request.Request(
                API_URL,
                headers={"User-Agent": f"teampcp-check/1.0.0 (github.com/midnightrunai/teampcp-watch)"}
            )
            with urllib.request.urlopen(req, timeout=5) as response:
                data = json.loads(response.read().decode())
                return data, "live"
        except (urllib.error.URLError, json.JSONDecodeError, Exception):
            pass

    return EMBEDDED_DB, "embedded"


def is_compromised(package_name, version, db):
    """Check if a specific package version is compromised."""
    packages = db.get("packages", [])
    for pkg in packages:
        if pkg["name"].lower() == package_name.lower():
            if version in pkg.get("compromised_versions", []):
                return True, pkg
    return False, None
