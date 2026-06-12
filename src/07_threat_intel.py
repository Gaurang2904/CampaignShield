"""
Phase 7 — Threat Intelligence  M(k)
Queries VirusTotal v3 and AbuseIPDB v2 per unique IP.
Demo mode (DEMO=true or missing API keys): uses pre-seeded mock verdicts
based on known CTU-13 botnet IPs so the pipeline runs without real API keys.

M(k) = |{ip∈k : VT_malicious>0 or AbuseIPDB_score>25}| / |k|
"""

import os
import time
import ipaddress
import requests
from dotenv import load_dotenv

load_dotenv()

VT_KEY        = os.getenv("VT_API_KEY", "")
ABUSE_KEY     = os.getenv("ABUSEIPDB_KEY", "")
DEMO_MODE     = os.getenv("DEMO", "true").lower() == "true" or not VT_KEY

VT_URL        = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
ABUSE_URL     = "https://api.abuseipdb.com/api/v2/check"

# Known CTU-13 botnet source IPs (scenarios 1-13) used in demo mock
_CTU13_BOTNET_IPS = {
    "147.32.84.165", "147.32.84.191", "147.32.84.192",
    "147.32.84.193", "147.32.84.204", "147.32.84.205",
    "147.32.84.206", "147.32.84.207", "147.32.84.208",
    "147.32.84.209", "147.32.84.170", "147.32.84.134",
    "147.32.84.163", "147.32.84.164",
    # Scenario 6 Murlo
    "147.32.84.180", "147.32.84.181", "147.32.84.182",
    # Scenario 9
    "147.32.84.150", "147.32.84.151",
}

_verdict_cache: dict[str, dict] = {}


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _mock_verdict(ip: str) -> dict:
    if ip in _CTU13_BOTNET_IPS:
        return {"vt": 5, "abuse": 80, "flagged": True}
    return {"vt": 0, "abuse": 0, "flagged": False}


def _query_virustotal(ip: str) -> int:
    """Returns malicious engine count or 0 on error."""
    try:
        resp = requests.get(
            VT_URL.format(ip=ip),
            headers={"x-apikey": VT_KEY},
            timeout=10,
        )
        if resp.status_code == 200:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            return int(stats.get("malicious", 0))
    except Exception:
        pass
    return 0


def _query_abuseipdb(ip: str) -> int:
    """Returns AbuseIPDB confidence score 0-100 or 0 on error."""
    try:
        resp = requests.get(
            ABUSE_URL,
            headers={"Key": ABUSE_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=10,
        )
        if resp.status_code == 200:
            return int(resp.json()["data"].get("abuseConfidenceScore", 0))
    except Exception:
        pass
    return 0


def get_verdict(ip: str) -> dict:
    """Returns {vt, abuse, flagged} for a single IP."""
    if ip in _verdict_cache:
        return _verdict_cache[ip]

    if _is_private(ip) or DEMO_MODE:
        result = _mock_verdict(ip)
    else:
        vt    = _query_virustotal(ip)
        time.sleep(0.25)  # 4 req/min VT free tier
        abuse = _query_abuseipdb(ip)
        flagged = vt > 0 or abuse > 25
        result  = {"vt": vt, "abuse": abuse, "flagged": flagged}

    _verdict_cache[ip] = result
    return result


def compute_threat_match(ips: list[str]) -> tuple[float, dict[str, dict]]:
    """
    M(k) = |{ip∈k : flagged}| / |k|
    Returns (M_k, {ip: verdict_dict}).
    """
    if not ips:
        return 0.0, {}

    verdicts = {}
    for ip in ips:
        verdicts[ip] = get_verdict(ip)

    flagged = sum(1 for v in verdicts.values() if v["flagged"])
    M_k = flagged / len(ips)
    return float(M_k), verdicts


def run(campaign_records: list[dict]) -> list[dict]:
    """
    Adds 'threat_match' and 'ip_scores' to each campaign record.
    """
    mode = "DEMO" if DEMO_MODE else "LIVE"
    print(f"[threat_intel] Mode={mode}. Processing {len(campaign_records)} campaigns ...")

    for rec in campaign_records:
        ips = rec.get("ips", [])
        M_k, verdicts = compute_threat_match(ips)
        rec["threat_match"] = M_k
        rec["ip_scores"] = {ip: {"vt": v["vt"], "abuse": v["abuse"]} for ip, v in verdicts.items()}
        flagged_n = sum(1 for v in verdicts.values() if v["flagged"])
        print(f"[threat_intel]   cluster {rec['cluster_id']}  M(k)={M_k:.3f}  flagged={flagged_n}/{len(ips)}")

    return campaign_records


if __name__ == "__main__":
    print("Phase 7 is called by the pipeline orchestrator with in-memory data.")
