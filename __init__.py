"""
VirusTotal API v3 — IOC enrichment wrapper.
Supports: IPs, domains, URLs, file hashes.
"""

import time
import requests
from typing import Optional

BASE_URL = "https://www.virustotal.com/api/v3"
TIMEOUT  = 15


class VirusTotalAPI:
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.headers = {"x-apikey": api_key}
        self.session = requests.Session()
        self.session.headers.update(self.headers)

    def _get(self, endpoint: str) -> Optional[dict]:
        try:
            resp = self.session.get(
                f"{BASE_URL}/{endpoint}", timeout=TIMEOUT
            )
            if resp.status_code == 200:
                return resp.json()
            elif resp.status_code == 404:
                return {"error": "not_found"}
            elif resp.status_code == 429:
                return {"error": "rate_limited"}
            else:
                return {"error": f"http_{resp.status_code}"}
        except requests.RequestException as e:
            return {"error": str(e)}

    def _parse_stats(self, data: dict) -> dict:
        """Extract malicious/suspicious counts from attributes."""
        try:
            stats = data["data"]["attributes"]["last_analysis_stats"]
            return {
                "malicious"  : stats.get("malicious", 0),
                "suspicious" : stats.get("suspicious", 0),
                "harmless"   : stats.get("harmless", 0),
                "undetected" : stats.get("undetected", 0),
                "total"      : sum(stats.values()),
            }
        except (KeyError, TypeError):
            return {}

    def check_ip(self, ip: str) -> dict:
        raw = self._get(f"ip_addresses/{ip}")
        if not raw or "error" in raw:
            return {"source": "virustotal", "ioc": ip, "type": "ip", "error": raw.get("error", "unknown")}

        stats    = self._parse_stats(raw)
        attrs    = raw.get("data", {}).get("attributes", {})
        result = {
            "source"     : "virustotal",
            "ioc"        : ip,
            "type"       : "ip",
            "country"    : attrs.get("country", "N/A"),
            "asn"        : attrs.get("asn", "N/A"),
            "as_owner"   : attrs.get("as_owner", "N/A"),
            "reputation" : attrs.get("reputation", 0),
            "stats"      : stats,
            "malicious"  : stats.get("malicious", 0),
            "verdict"    : self._verdict(stats),
        }
        return result

    def check_domain(self, domain: str) -> dict:
        raw = self._get(f"domains/{domain}")
        if not raw or "error" in raw:
            return {"source": "virustotal", "ioc": domain, "type": "domain", "error": raw.get("error", "unknown")}

        stats = self._parse_stats(raw)
        attrs = raw.get("data", {}).get("attributes", {})
        return {
            "source"      : "virustotal",
            "ioc"         : domain,
            "type"        : "domain",
            "registrar"   : attrs.get("registrar", "N/A"),
            "creation_date": attrs.get("creation_date", "N/A"),
            "reputation"  : attrs.get("reputation", 0),
            "categories"  : list(attrs.get("categories", {}).values())[:3],
            "stats"       : stats,
            "malicious"   : stats.get("malicious", 0),
            "verdict"     : self._verdict(stats),
        }

    def check_url(self, url: str) -> dict:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        raw = self._get(f"urls/{url_id}")
        if not raw or "error" in raw:
            return {"source": "virustotal", "ioc": url, "type": "url", "error": raw.get("error", "unknown")}

        stats = self._parse_stats(raw)
        attrs = raw.get("data", {}).get("attributes", {})
        return {
            "source"   : "virustotal",
            "ioc"      : url,
            "type"     : "url",
            "final_url": attrs.get("last_final_url", url),
            "title"    : attrs.get("title", "N/A"),
            "stats"    : stats,
            "malicious": stats.get("malicious", 0),
            "verdict"  : self._verdict(stats),
        }

    def check_hash(self, file_hash: str) -> dict:
        raw = self._get(f"files/{file_hash}")
        if not raw or "error" in raw:
            return {"source": "virustotal", "ioc": file_hash, "type": "hash", "error": raw.get("error", "unknown")}

        stats = self._parse_stats(raw)
        attrs = raw.get("data", {}).get("attributes", {})
        return {
            "source"     : "virustotal",
            "ioc"        : file_hash,
            "type"       : "hash",
            "name"       : attrs.get("meaningful_name", "N/A"),
            "file_type"  : attrs.get("type_description", "N/A"),
            "size"       : attrs.get("size", 0),
            "tags"       : attrs.get("tags", [])[:5],
            "stats"      : stats,
            "malicious"  : stats.get("malicious", 0),
            "verdict"    : self._verdict(stats),
        }

    @staticmethod
    def _verdict(stats: dict) -> str:
        if not stats:
            return "unknown"
        mal = stats.get("malicious", 0)
        sus = stats.get("suspicious", 0)
        if mal >= 5:   return "malicious"
        if mal >= 1:   return "suspicious"
        if sus >= 3:   return "suspicious"
        return "clean"
