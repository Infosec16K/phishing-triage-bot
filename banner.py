"""JSON report generator."""

import json
from datetime  import datetime
from pathlib   import Path
from core.email_parser import EmailIOCs


def generate_json_report(iocs: EmailIOCs, enriched: dict, score: dict, output_path: str):
    report = {
        "meta": {
            "tool"      : "Phishing Triage Bot",
            "version"   : "1.0.0",
            "generated" : datetime.utcnow().isoformat() + "Z",
        },
        "email": {
            "subject"   : iocs.subject,
            "sender"    : iocs.sender,
            "reply_to"  : iocs.reply_to,
            "date"      : iocs.date,
            "x_mailer"  : iocs.x_mailer,
            "x_originating_ip": iocs.x_originating_ip,
            "received_ips": iocs.received_ips,
        },
        "iocs": {
            "ips"        : iocs.ips,
            "domains"    : iocs.domains,
            "urls"       : iocs.urls,
            "hashes"     : iocs.hashes,
            "attachments": iocs.attachments,
        },
        "threat_intel": enriched,
        "scoring": score,
    }

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)
