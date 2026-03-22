"""
AbuseIPDB API v2 — IP reputation and abuse reports.
"""

import requests
from typing import Optional

BASE_URL = "https://api.abuseipdb.com/api/v2"
TIMEOUT  = 15


class AbuseIPDBAPI:
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.headers = {
            "Key"   : api_key,
            "Accept": "application/json",
        }
        self.session = requests.Session()
        self.session.headers.update(self.headers)

    def check_ip(self, ip: str, max_age_days: int = 90) -> dict:
        """
        Check an IP against AbuseIPDB.

        Args:
            ip: IPv4 or IPv6 address
            max_age_days: Only return reports from past N days

        Returns:
            Enriched result dict
        """
        try:
            resp = self.session.get(
                f"{BASE_URL}/check",
                params={
                    "ipAddress"    : ip,
                    "maxAgeInDays" : max_age_days,
                    "verbose"      : True,
                },
                timeout=TIMEOUT,
            )

            if resp.status_code == 429:
                return {"source": "abuseipdb", "ioc": ip, "error": "rate_limited"}
            if resp.status_code != 200:
                return {"source": "abuseipdb", "ioc": ip, "error": f"http_{resp.status_code}"}

            data = resp.json().get("data", {})

            abuse_score = data.get("abuseConfidenceScore", 0)

            return {
                "source"          : "abuseipdb",
                "ioc"             : ip,
                "type"            : "ip",
                "abuse_score"     : abuse_score,          # 0-100
                "total_reports"   : data.get("totalReports", 0),
                "distinct_users"  : data.get("numDistinctUsers", 0),
                "country"         : data.get("countryCode", "N/A"),
                "isp"             : data.get("isp", "N/A"),
                "domain"          : data.get("domain", "N/A"),
                "usage_type"      : data.get("usageType", "N/A"),
                "tor"             : data.get("isTor", False),
                "whitelisted"     : data.get("isWhitelisted", False),
                "last_reported"   : data.get("lastReportedAt", "N/A"),
                "verdict"         : self._verdict(abuse_score),
            }

        except requests.RequestException as e:
            return {"source": "abuseipdb", "ioc": ip, "error": str(e)}

    def check_block(self, cidr: str) -> dict:
        """Check an entire CIDR block."""
        try:
            resp = self.session.get(
                f"{BASE_URL}/check-block",
                params={"network": cidr, "maxAgeInDays": 30},
                timeout=TIMEOUT,
            )
            if resp.status_code != 200:
                return {"source": "abuseipdb", "ioc": cidr, "error": f"http_{resp.status_code}"}

            data = resp.json()
            return {
                "source"      : "abuseipdb",
                "ioc"         : cidr,
                "type"        : "cidr",
                "reported_ips": len(data.get("data", {}).get("reportedAddress", [])),
            }
        except requests.RequestException as e:
            return {"source": "abuseipdb", "ioc": cidr, "error": str(e)}

    @staticmethod
    def _verdict(score: int) -> str:
        if score >= 80: return "malicious"
        if score >= 25: return "suspicious"
        return "clean"
