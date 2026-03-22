"""Terminal report — pretty prints full triage results."""

from core.email_parser import EmailIOCs
from utils.printer     import Printer


def print_terminal_report(iocs: EmailIOCs, enriched: dict, score: dict, printer: Printer):
    p = printer

    # ── Email Header Info ──────────────────────────────────────
    p.section("Email Metadata")
    print(f"  {'Subject':<18}: {iocs.subject or 'N/A'}")
    print(f"  {'From':<18}: {iocs.sender or 'N/A'}")
    print(f"  {'Reply-To':<18}: {iocs.reply_to or 'N/A'}")
    print(f"  {'Date':<18}: {iocs.date or 'N/A'}")
    print(f"  {'X-Mailer':<18}: {iocs.x_mailer or 'N/A'}")
    print(f"  {'X-Originating-IP':<18}: {iocs.x_originating_ip or 'N/A'}")
    if iocs.received_ips:
        print(f"  {'Received IPs':<18}: {', '.join(iocs.received_ips)}")

    # ── IOC Counts ────────────────────────────────────────────
    p.section("Extracted IOCs")
    print(f"  IPs          : {len(iocs.ips)}")
    print(f"  Domains      : {len(iocs.domains)}")
    print(f"  URLs         : {len(iocs.urls)}")
    print(f"  File Hashes  : {len(iocs.hashes)}")
    print(f"  Attachments  : {len(iocs.attachments)}")

    if iocs.attachments:
        print()
        print("  Attachments:")
        for att in iocs.attachments:
            print(f"    ├─ {att['filename']} ({att['size_bytes']} bytes)")
            print(f"    │  MD5    : {att['md5']}")
            print(f"    │  SHA256 : {att['sha256']}")

    # ── Threat Intel Results ───────────────────────────────────
    if enriched:
        p.section("Threat Intelligence Results")
        for key, results in enriched.items():
            ioc_type, ioc_val = key.split(":", 1)
            print(f"\n  IOC: {ioc_val}  [{ioc_type}]")
            for r in results:
                if "error" in r:
                    p.warn(f"    [{r.get('source','?').upper():<12}] Error: {r['error']}")
                else:
                    p.verdict(
                        r.get("source", "?").upper(),
                        ioc_val,
                        r.get("verdict", "unknown"),
                        r
                    )

    # ── Scoring Factors ────────────────────────────────────────
    if score["factors"]:
        p.section("Scoring Factors")
        for f in score["factors"]:
            print(f"  {f['impact']:>5}  │  {f['factor']}")
            print(f"         │  → {f['value'][:80]}")

    # ── IOC Summary ───────────────────────────────────────────
    p.section("IOC Summary")
    s = score["ioc_summary"]
    print(f"  Total checked : {s['total']}")
    print(f"  Malicious     : {s['malicious']}")
    print(f"  Suspicious    : {s['suspicious']}")
    print(f"  Clean         : {s['clean']}")

    # ── Final Score ───────────────────────────────────────────
    p.score_box(score["score"], score["verdict"])

    # ── Recommended Actions ───────────────────────────────────
    _print_recommendations(score["verdict"], iocs, printer)


def _print_recommendations(verdict: str, iocs: EmailIOCs, p: Printer):
    p.section("Recommended Actions")

    actions = {
        "CRITICAL": [
            "🚨 ISOLATE the recipient's machine immediately",
            "🔒 Block all malicious IPs/domains at perimeter firewall",
            "📧 Pull and quarantine the email from all mailboxes",
            "🔍 Hunt for lateral movement from recipient machine",
            "📋 Open P1 incident ticket — escalate to Tier 2/3",
            "🧪 Submit attachments to sandbox (Any.run / Hybrid Analysis)",
            "🔑 Force password reset for all affected accounts",
        ],
        "HIGH": [
            "⚠️  Quarantine the email from recipient mailbox",
            "🌐 Block suspicious IPs/domains in proxy/firewall",
            "🔍 Check recipient for signs of compromise",
            "📋 Open incident ticket and track",
            "🧪 Submit suspicious attachments to sandbox",
        ],
        "MEDIUM": [
            "📧 Move email to quarantine for review",
            "🔍 Enrich remaining IOCs manually",
            "📋 Log for tracking and pattern analysis",
            "🧑‍💼 Check with recipient if they interacted with the email",
        ],
        "LOW": [
            "📋 Log event for tracking",
            "👀 Monitor sender for future emails",
            "📚 Potentially use for phishing awareness training",
        ],
        "CLEAN": [
            "✅ No immediate action required",
            "📋 Log as false positive if user reported",
        ],
    }

    for action in actions.get(verdict, ["Review manually"]):
        print(f"  {action}")
    print()
