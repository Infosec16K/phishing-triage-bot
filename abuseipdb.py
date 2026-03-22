"""
AlienVault OTX API — Threat intelligence pulses.
Supports: IPs, domains, URLs, file hashes.
"""

import requests
from typing import Optional

BASE_URL = "https://otx.alienvault.com/api/v1"
TIMEOUT  = 15


class AlienVaultOTXAPI:
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.headers = {"X-OTX-API-KEY": api_key}
        self.session = requests.Session()
        self.session.headers.update(self.headers)

    def _get(self, endpoint: str) -> Optional[dict]:
        try:
            resp = self.session.get(
                f"{BASE_URL}/{endpoint}", timeout=TIMEOUT
            )
            if resp.status_code == 200:
                return resp.json()
            return {"error": f"http_{resp.status_code}"}
        except requests.RequestException as e:
            return {"error": str(e)}

    def _pulse_count(self, data: dict) -> int:
        try:
            return data.get("pulse_info", {}).get("count", 0)
        except (AttributeError, TypeError):
            return 0

    def _get_pulse_names(self, data: dict, limit: int = 5) -> list:
        try:
            pulses = data.get("pulse_info", {}).get("pulses", [])
            return [p.get("name", "") for p in pulses[:limit]]
        except (AttributeError, TypeError):
            return []

    def check_ip(self, ip: str) -> dict:
        general = self._get(f"indicators/IPv4/{ip}/general")
        if not general or "error" in general:
            return {"source": "otx", "ioc": ip, "error": general.get("error", "unknown")}

        geo     = self._get(f"indicators/IPv4/{ip}/geo") or {}
        pulses  = self._pulse_count(general)

        return {
            "source"        : "otx",
            "ioc"           : ip,
            "type"          : "ip",
            "pulse_count"   : pulses,
            "pulse_names"   : self._get_pulse_names(general),
            "country"       : geo.get("country_name", general.get("country_name", "N/A")),
            "city"          : geo.get("city", "N/A"),
            "asn"           : general.get("asn", "N/A"),
            "reputation"    : general.get("reputation", 0),
            "malware_families": self._get_malware_families(general),
            "verdict"       : self._verdict(pulses),
        }

    def check_domain(self, domain: str) -> dict:
        general = self._get(f"indicators/domain/{domain}/general")
        if not general or "error" in general:
            return {"source": "otx", "ioc": domain, "error": general.get("error", "unknown")}

        pulses = self._pulse_count(general)
        return {
            "source"         : "otx",
            "ioc"            : domain,
            "type"           : "domain",
            "pulse_count"    : pulses,
            "pulse_names"    : self._get_pulse_names(general),
            "alexa_rank"     : general.get("alexa", "N/A"),
            "whois"          : general.get("whois", "N/A")[:100] if general.get("whois") else "N/A",
            "malware_families": self._get_malware_families(general),
            "verdict"        : self._verdict(pulses),
        }

    def check_url(self, url: str) -> dict:
        general = self._get(f"indicators/url/{url}/general")
        if not general or "error" in general:
            return {"source": "otx", "ioc": url, "error": general.get("error", "unknown")}

        pulses = self._pulse_count(general)
        return {
            "source"      : "otx",
            "ioc"         : url,
            "type"        : "url",
            "pulse_count" : pulses,
            "pulse_names" : self._get_pulse_names(general),
            "verdict"     : self._verdict(pulses),
        }

    def check_hash(self, file_hash: str) -> dict:
        general = self._get(f"indicators/file/{file_hash}/general")
        if not general or "error" in general:
            return {"source": "otx", "ioc": file_hash, "error": general.get("error", "unknown")}

        analysis = self._get(f"indicators/file/{file_hash}/analysis") or {}
        pulses   = self._pulse_count(general)

        return {
            "source"          : "otx",
            "ioc"             : file_hash,
            "type"            : "hash",
            "pulse_count"     : pulses,
            "pulse_names"     : self._get_pulse_names(general),
            "file_type"       : analysis.get("info", {}).get("results", {}).get("file_type", "N/A"),
            "malware_families": self._get_malware_families(general),
            "verdict"         : self._verdict(pulses),
        }

    def _get_malware_families(self, data: dict) -> list:
        try:
            pulses = data.get("pulse_info", {}).get("pulses", [])
            families = set()
            for p in pulses:
                for tag in p.get("tags", []):
                    if len(tag) > 2:
                        families.add(tag.lower())
            return list(families)[:5]
        except Exception:
            return []

    @staticmethod
    def _verdict(pulse_count: int) -> str:
        if pulse_count >= 5:  return "malicious"
        if pulse_count >= 1:  return "suspicious"
        return "clean"
