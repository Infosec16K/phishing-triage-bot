"""
Shodan API — Internet-facing host intelligence.
Supports: IPs (open ports, banners, CVEs, hostnames).
"""

import requests
from typing import Optional

BASE_URL = "https://api.shodan.io"
TIMEOUT  = 15


class ShodanAPI:
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.session = requests.Session()

    def _get(self, endpoint: str, params: dict = None) -> Optional[dict]:
        p = {"key": self.api_key}
        if params:
            p.update(params)
        try:
            resp = self.session.get(
                f"{BASE_URL}/{endpoint}", params=p, timeout=TIMEOUT
            )
            if resp.status_code == 200:
                return resp.json()
            elif resp.status_code == 404:
                return {"error": "not_found"}
            elif resp.status_code == 401:
                return {"error": "invalid_api_key"}
            return {"error": f"http_{resp.status_code}"}
        except requests.RequestException as e:
            return {"error": str(e)}

    def check_ip(self, ip: str) -> dict:
        """
        Look up an IP on Shodan.
        Returns open ports, services, CVEs, hostnames.
        """
        data = self._get(f"shodan/host/{ip}")
        if not data or "error" in data:
            return {
                "source": "shodan",
                "ioc": ip,
                "error": data.get("error", "unknown") if data else "no_response"
            }

        # Extract open ports
        ports = data.get("ports", [])

        # Extract service banners
        services = []
        for item in data.get("data", [])[:8]:
            svc = {
                "port"    : item.get("port"),
                "protocol": item.get("transport", "tcp"),
                "product" : item.get("product", ""),
                "version" : item.get("version", ""),
                "banner"  : (item.get("data", "") or "")[:100],
            }
            services.append(svc)

        # Extract CVEs
        vulns = list(data.get("vulns", {}).keys())[:10]

        # Extract hostnames
        hostnames = data.get("hostnames", [])[:5]

        # Org / ISP
        org = data.get("org", data.get("isp", "N/A"))

        return {
            "source"    : "shodan",
            "ioc"       : ip,
            "type"      : "ip",
            "org"       : org,
            "country"   : data.get("country_name", "N/A"),
            "city"      : data.get("city", "N/A"),
            "os"        : data.get("os", "N/A"),
            "open_ports": ports,
            "services"  : services,
            "hostnames" : hostnames,
            "vulns"     : vulns,
            "tags"      : data.get("tags", []),
            "last_update": data.get("last_update", "N/A"),
            "verdict"   : self._verdict(vulns, ports, data.get("tags", [])),
        }

    @staticmethod
    def _verdict(vulns: list, ports: list, tags: list) -> str:
        if vulns:                            return "malicious"
        if "malware" in tags:                return "malicious"
        if "tor" in tags or "vpn" in tags:   return "suspicious"
        suspicious_ports = {4444, 8080, 8888, 9001, 1080, 3128}
        if any(p in suspicious_ports for p in ports): return "suspicious"
        return "unknown"
