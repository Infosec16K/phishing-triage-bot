"""
Printer — cross-platform colored terminal output.
Uses colorama for Windows ANSI support.
Falls back gracefully if colorama not installed.
"""

import sys
import os

try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)  # required for Windows CMD
    _COLOR = True
except ImportError:
    _COLOR = False


class _NoColor:
    """Fallback when colorama unavailable."""
    RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = BLUE = RESET = ""
    BRIGHT = DIM = ""


class Printer:
    VERDICT_COLORS = {
        "malicious" : "RED",
        "suspicious": "YELLOW",
        "clean"     : "GREEN",
        "unknown"   : "CYAN",
    }

    def __init__(self, no_color: bool = False):
        self.enabled = _COLOR and not no_color
        self.C = Fore   if self.enabled else _NoColor()
        self.S = Style  if self.enabled else _NoColor()

    def _c(self, color: str, text: str) -> str:
        if not self.enabled:
            return text
        return getattr(self.C, color, "") + text + self.S.RESET_ALL

    def banner_line(self, text: str):
        print(self._c("CYAN", text))

    def section(self, title: str):
        bar = "─" * 60
        print(f"\n{self._c('CYAN', bar)}")
        print(f"{self._c('CYAN', '  ' + title)}")
        print(f"{self._c('CYAN', bar)}")

    def step(self, msg: str):
        print(f"{self._c('CYAN', '[*]')} {msg}")

    def success(self, msg: str):
        print(f"{self._c('GREEN', '[✓]')} {msg}")

    def warn(self, msg: str):
        print(f"{self._c('YELLOW', '[!]')} {msg}")

    def error(self, msg: str):
        print(f"{self._c('RED', '[✗]')} {msg}", file=sys.stderr)

    def info(self, msg: str):
        print(f"{self._c('WHITE', '[i]')} {msg}")

    def debug(self, msg: str):
        print(f"{self._c('MAGENTA', '[d]')} {msg}")

    def verdict(self, source: str, ioc: str, verdict: str, data: dict):
        """Print a single IOC verdict line."""
        color_map = {
            "malicious" : "RED",
            "suspicious": "YELLOW",
            "clean"     : "GREEN",
            "unknown"   : "CYAN",
        }
        color  = color_map.get(verdict.lower(), "WHITE")
        icon   = {"malicious": "💀", "suspicious": "⚠️ ", "clean": "✅", "unknown": "❔"}.get(verdict.lower(), "?")
        label  = f"[{source:<12}]"
        v_str  = self._c(color, f"{icon} {verdict.upper():<10}")
        ioc_str= self._c("WHITE", ioc[:60])

        print(f"  {self._c('CYAN', label)} {v_str} {ioc_str}")

        # Extra detail lines
        details = self._build_detail(source.lower(), data)
        for d in details:
            print(f"               {self._c('MAGENTA', d)}")

    def _build_detail(self, source: str, data: dict) -> list:
        lines = []
        if source == "virustotal":
            stats = data.get("stats", {})
            if stats:
                lines.append(f"Detections: {stats.get('malicious',0)}/{stats.get('total',0)}"
                              f"  | Country: {data.get('country','?')}"
                              f"  | AS: {data.get('as_owner', data.get('asn','?'))}")
        elif source == "abuseipdb":
            lines.append(f"Abuse Score: {data.get('abuse_score','?')}/100"
                         f"  | Reports: {data.get('total_reports','?')}"
                         f"  | ISP: {data.get('isp','?')}"
                         f"  | Tor: {data.get('tor','?')}")
        elif source == "otx":
            pulses = data.get("pulse_count", 0)
            lines.append(f"Pulses: {pulses}"
                         f"  | Families: {', '.join(data.get('malware_families', [])) or 'none'}")
        elif source == "shodan":
            ports = data.get("open_ports", [])
            vulns = data.get("vulns", [])
            lines.append(f"Ports: {ports[:8]}"
                         f"  | CVEs: {len(vulns)}"
                         f"  | Org: {data.get('org','?')}")
        return lines

    def score_box(self, score: int, verdict: str):
        """Print the final severity score box."""
        color_map = {
            "CRITICAL": "RED",
            "HIGH"    : "YELLOW",
            "MEDIUM"  : "YELLOW",
            "LOW"     : "GREEN",
            "CLEAN"   : "GREEN",
        }
        color = color_map.get(verdict, "WHITE")
        bar   = "═" * 44
        print(f"\n  ╔{bar}╗")
        print(f"  ║{'  PHISHING SEVERITY SCORE':^44}║")
        print(f"  ╠{bar}╣")
        print(f"  ║{self._c(color, f'  Score   : {score}/100'):<53}║")
        print(f"  ║{self._c(color, f'  Verdict : {verdict}'):<53}║")
        print(f"  ╚{bar}╝\n")
