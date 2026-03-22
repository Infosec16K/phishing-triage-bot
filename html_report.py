"""
Phishing Triage Bot — Core Engine.
Orchestrates: email parsing → IOC extraction → API enrichment → scoring → report.
"""

import os
import sys
import time
from pathlib    import Path
from datetime   import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing     import Optional

from core.email_parser  import parse_email_file, parse_single_ioc, EmailIOCs
from core.scorer        import score_email
from utils.printer      import Printer
from reports.terminal   import print_terminal_report
from reports.html_report import generate_html_report
from reports.json_report import generate_json_report


class PhishingTriageBot:
    """
    Main orchestrator for phishing email triage.

    Flow:
        1. Parse email → extract IOCs
        2. Enrich each IOC via enabled APIs (threaded)
        3. Score overall severity
        4. Print terminal report
        5. Optionally save HTML / JSON report
    """

    def __init__(self, config, skip_apis: set = None, verbose: bool = False, no_color: bool = False):
        self.config    = config
        self.skip_apis = skip_apis or set()
        self.verbose   = verbose
        self.printer   = Printer(no_color=no_color)

        # ── initialise enabled API clients ────────────────────
        self.apis = {}
        self._init_apis()

        p = self.printer
        p.info(f"APIs loaded : {', '.join(self.apis.keys()) or 'none'}")

    def _init_apis(self):
        if "virustotal" not in self.skip_apis and self.config.vt_key:
            from apis.virustotal import VirusTotalAPI
            self.apis["virustotal"] = VirusTotalAPI(self.config.vt_key)

        if "abuseipdb" not in self.skip_apis and self.config.abuseipdb_key:
            from apis.abuseipdb import AbuseIPDBAPI
            self.apis["abuseipdb"] = AbuseIPDBAPI(self.config.abuseipdb_key)

        if "otx" not in self.skip_apis and self.config.otx_key:
            from apis.otx import AlienVaultOTXAPI
            self.apis["otx"] = AlienVaultOTXAPI(self.config.otx_key)

        if "shodan" not in self.skip_apis and self.config.shodan_key:
            from apis.shodan import ShodanAPI
            self.apis["shodan"] = ShodanAPI(self.config.shodan_key)

    # ──────────────────────────────────────────────────────────
    # PUBLIC METHODS
    # ──────────────────────────────────────────────────────────

    def triage_email(self, email_path: str, report_fmt: Optional[str] = None, output_dir: str = "reports"):
        """Parse a .eml file, enrich IOCs, score, and report."""
        p = self.printer
        p.section(f"Triaging: {Path(email_path).name}")

        # 1. Parse
        p.step("Parsing email...")
        try:
            iocs = parse_email_file(email_path)
        except FileNotFoundError as e:
            p.error(str(e))
            return

        p.success(f"Extracted {iocs.total_ioc_count()} IOCs  "
                  f"({len(iocs.ips)} IPs, {len(iocs.domains)} domains, "
                  f"{len(iocs.urls)} URLs, {len(iocs.hashes)} hashes, "
                  f"{len(iocs.attachments)} attachments)")

        if self.verbose:
            self._print_raw_iocs(iocs)

        # 2. Enrich
        p.step("Enriching IOCs via threat intel APIs...")
        enriched = self._enrich_all_iocs(iocs)

        # 3. Score
        score_result = score_email(iocs, enriched)

        # 4. Print report
        print_terminal_report(iocs, enriched, score_result, self.printer)

        # 5. Save report
        if report_fmt:
            self._save_report(email_path, iocs, enriched, score_result, report_fmt, output_dir)

    def triage_single_ioc(self, ioc_str: str):
        """Enrich and print a single IOC."""
        p = self.printer
        ioc = parse_single_ioc(ioc_str)
        p.section(f"Single IOC: {ioc['value']} [{ioc['type']}]")
        p.step("Querying threat intel APIs...")

        results = self._enrich_ioc(ioc["value"], ioc["type"])
        self._print_ioc_results(ioc["value"], results)

    def bulk_triage(self, directory: str, report_fmt: Optional[str] = None, output_dir: str = "reports"):
        """Triage all .eml files in a directory."""
        p = self.printer
        eml_files = list(Path(directory).glob("*.eml"))

        if not eml_files:
            p.warn(f"No .eml files found in: {directory}")
            return

        p.section(f"Bulk Triage — {len(eml_files)} email(s) found")
        for i, eml in enumerate(eml_files, 1):
            p.info(f"\n[{i}/{len(eml_files)}] {eml.name}")
            self.triage_email(str(eml), report_fmt, output_dir)
            time.sleep(0.5)  # small delay between files

    # ──────────────────────────────────────────────────────────
    # ENRICHMENT ENGINE
    # ──────────────────────────────────────────────────────────

    def _enrich_all_iocs(self, iocs: EmailIOCs) -> dict:
        """
        Enrich all IOCs in parallel using ThreadPoolExecutor.
        Returns: {"ip:1.2.3.4": [...results...], "domain:evil.com": [...]}
        """
        tasks = []
        # IPs
        for ip in iocs.ips[:10]:       # cap at 10 to avoid rate limits
            tasks.append(("ip", ip))
        # Domains
        for d in iocs.domains[:10]:
            tasks.append(("domain", d))
        # URLs (VT + OTX only)
        for u in iocs.urls[:5]:
            tasks.append(("url", u))
        # Hashes
        for h in iocs.hashes[:10]:
            ioc_info = parse_single_ioc(h)
            tasks.append((ioc_info["type"], h))

        results = {}
        with ThreadPoolExecutor(max_workers=6) as executor:
            future_map = {
                executor.submit(self._enrich_ioc, value, ioc_type): (ioc_type, value)
                for ioc_type, value in tasks
            }
            for future in as_completed(future_map):
                ioc_type, value = future_map[future]
                key = f"{ioc_type}:{value}"
                try:
                    results[key] = future.result()
                except Exception as e:
                    results[key] = [{"error": str(e)}]

        return results

    def _enrich_ioc(self, value: str, ioc_type: str) -> list:
        """Query all enabled APIs for a single IOC. Returns list of results."""
        results = []

        # ── VirusTotal ────────────────────────────────────────
        if "virustotal" in self.apis:
            vt = self.apis["virustotal"]
            if ioc_type == "ip":
                results.append(vt.check_ip(value))
            elif ioc_type == "domain":
                results.append(vt.check_domain(value))
            elif ioc_type == "url":
                results.append(vt.check_url(value))
            elif ioc_type in ("hash_md5", "hash_sha1", "hash_sha256"):
                results.append(vt.check_hash(value))

        # ── AbuseIPDB (IPs only) ──────────────────────────────
        if "abuseipdb" in self.apis and ioc_type == "ip":
            results.append(self.apis["abuseipdb"].check_ip(value))

        # ── AlienVault OTX ────────────────────────────────────
        if "otx" in self.apis:
            otx = self.apis["otx"]
            if ioc_type == "ip":
                results.append(otx.check_ip(value))
            elif ioc_type == "domain":
                results.append(otx.check_domain(value))
            elif ioc_type == "url":
                results.append(otx.check_url(value))
            elif ioc_type in ("hash_md5", "hash_sha1", "hash_sha256"):
                results.append(otx.check_hash(value))

        # ── Shodan (IPs only) ─────────────────────────────────
        if "shodan" in self.apis and ioc_type == "ip":
            results.append(self.apis["shodan"].check_ip(value))

        return results

    # ──────────────────────────────────────────────────────────
    # HELPERS
    # ──────────────────────────────────────────────────────────

    def _print_raw_iocs(self, iocs: EmailIOCs):
        p = self.printer
        if iocs.ips:      p.debug(f"IPs     : {', '.join(iocs.ips)}")
        if iocs.domains:  p.debug(f"Domains : {', '.join(iocs.domains[:5])}")
        if iocs.urls:     p.debug(f"URLs    : {len(iocs.urls)} found")
        if iocs.hashes:   p.debug(f"Hashes  : {', '.join(iocs.hashes[:3])}")

    def _print_ioc_results(self, value: str, results: list):
        p = self.printer
        for r in results:
            if "error" in r:
                p.warn(f"  [{r.get('source','?').upper()}] Error: {r['error']}")
                continue
            verdict = r.get("verdict", "unknown")
            p.verdict(r.get("source", "?").upper(), value, verdict, r)

    def _save_report(self, email_path, iocs, enriched, score, fmt, output_dir):
        p = self.printer
        os.makedirs(output_dir, exist_ok=True)
        stem      = Path(email_path).stem
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = f"{stem}_{timestamp}"

        if fmt in ("html", "both"):
            out = Path(output_dir) / f"{base_name}.html"
            generate_html_report(iocs, enriched, score, str(out))
            p.success(f"HTML report saved: {out}")

        if fmt in ("json", "both"):
            out = Path(output_dir) / f"{base_name}.json"
            generate_json_report(iocs, enriched, score, str(out))
            p.success(f"JSON report saved: {out}")
