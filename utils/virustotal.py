"""VirusTotal v3 client. Returns real API data when VIRUSTOTAL_API_KEY is set,
otherwise returns {'configured': False} so callers fall back to local heuristics.
Never fabricates verdicts."""
import base64
import requests
from config import Config

BASE = "https://www.virustotal.com/api/v3"
TIMEOUT = 20

def configured() -> bool:
    return bool(Config.VIRUSTOTAL_API_KEY)

def _headers():
    return {"x-apikey": Config.VIRUSTOTAL_API_KEY}

def vt_get_url_report(url: str) -> dict:
    """Get real VirusTotal URL report. Submits URL for analysis if not found."""
    if not configured():
        return {"configured": False}
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        r = requests.get(f"{BASE}/urls/{url_id}", headers=_headers(), timeout=TIMEOUT)
        if r.status_code == 404:
            # Submit URL for scanning (real submission, analysis may take time)
            s = requests.post(f"{BASE}/urls", headers=_headers(), data={"url": url}, timeout=TIMEOUT)
            if s.status_code in (200, 201):
                return {"configured": True, "found": False, "submitted": True,
                        "note": "URL submitted to VirusTotal for analysis; re-scan in a few minutes.",
                        "raw_status": s.status_code}
            return {"configured": True, "found": False, "error": f"VT submit status {s.status_code}: {s.text[:300]}"}
        r.raise_for_status()
        data = r.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)
        total = malicious + suspicious + harmless + undetected
        reputation = data.get("reputation", 0)
        return {"configured": True, "found": True, "stats": stats,
                "malicious": malicious, "suspicious": suspicious, "total": total,
                "reputation": reputation, "raw": {k: data.get(k) for k in ("reputation", "last_analysis_date", "categories")}}
    except Exception as e:
        return {"configured": True, "found": False, "error": str(e)[:500]}

def vt_get_file_report(sha256: str) -> dict:
    if not configured():
        return {"configured": False}
    try:
        r = requests.get(f"{BASE}/files/{sha256}", headers=_headers(), timeout=TIMEOUT)
        if r.status_code == 404:
            return {"configured": True, "found": False, "note": "Hash not in VirusTotal database."}
        r.raise_for_status()
        data = r.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        return {"configured": True, "found": True,
                "stats": stats,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "names": data.get("names", [])[:10],
                "type": data.get("type_description", ""),
                "size": data.get("size", 0)}
    except Exception as e:
        return {"configured": True, "found": False, "error": str(e)[:500]}

def vt_get_ip_report(ip: str) -> dict:
    if not configured():
        return {"configured": False}
    try:
        r = requests.get(f"{BASE}/ip_addresses/{ip.strip()}", headers=_headers(), timeout=TIMEOUT)
        if r.status_code == 404:
            return {"configured": True, "found": False, "note": "IP not in VirusTotal database."}
        r.raise_for_status()
        data = r.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        return {"configured": True, "found": True, "stats": stats,
                "malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
                "reputation": data.get("reputation", 0),
                "country": data.get("country", ""), "asn": data.get("asn", "")}
    except Exception as e:
        return {"configured": True, "found": False, "error": str(e)[:500]}

def vt_get_domain_report(domain: str) -> dict:
    if not configured():
        return {"configured": False}
    try:
        d = domain.strip().lower()
        r = requests.get(f"{BASE}/domains/{d}", headers=_headers(), timeout=TIMEOUT)
        if r.status_code == 404:
            return {"configured": True, "found": False, "note": "Domain not in VirusTotal database."}
        r.raise_for_status()
        data = r.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        return {"configured": True, "found": True, "stats": stats,
                "malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
                "reputation": data.get("reputation", 0),
                "categories": data.get("categories", {})}
    except Exception as e:
        return {"configured": True, "found": False, "error": str(e)[:500]}
