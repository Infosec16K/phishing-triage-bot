"""
Scorer — calculates overall phishing severity from enriched IOC results.
Returns a score (0–100) and verdict: CRITICAL / HIGH / MEDIUM / LOW / CLEAN
"""

from core.email_parser import EmailIOCs


VERDICT_WEIGHTS = {
    "malicious"  : 30,
    "suspicious" : 10,
    "clean"      : 0,
    "unknown"    : 0,
}

ATTACHMENT_RISKY_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".jar", ".scr", ".hta", ".com", ".pif", ".iso", ".img",
    ".doc", ".docm", ".xlsm", ".xls", ".ppt", ".pptm",
}


def score_email(iocs: EmailIOCs, enriched: dict) -> dict:
    """
    Calculate overall phishing score.

    Scoring factors:
    - Malicious IOC verdicts from each API         (+30 per malicious, +10 per suspicious)
    - Number of malicious detections               (multiplier)
    - Risky attachments                            (+20 each)
    - Suspicious subject keywords                  (+10)
    - Reply-To mismatch from sender                (+15)
    - External IP in received chain                (+5)

    Returns:
        {
            "score": int (0-100),
            "verdict": str,
            "factors": [...],
            "ioc_summary": {...},
        }
    """
    score   = 0
    factors = []
    ioc_summary = {
        "total"     : 0,
        "malicious" : 0,
        "suspicious": 0,
        "clean"     : 0,
    }

    # ── API verdicts ─────────────────────────────────────────
    for key, results in enriched.items():
        for r in results:
            if "error" in r:
                continue
            verdict = r.get("verdict", "unknown")
            ioc_summary["total"] += 1
            if verdict == "malicious":
                ioc_summary["malicious"] += 1
                score += VERDICT_WEIGHTS["malicious"]
                factors.append({
                    "factor"  : f"Malicious IOC [{r.get('source','?').upper()}]",
                    "value"   : r.get("ioc", key),
                    "impact"  : "+30",
                })
            elif verdict == "suspicious":
                ioc_summary["suspicious"] += 1
                score += VERDICT_WEIGHTS["suspicious"]
                factors.append({
                    "factor"  : f"Suspicious IOC [{r.get('source','?').upper()}]",
                    "value"   : r.get("ioc", key),
                    "impact"  : "+10",
                })
            else:
                ioc_summary["clean"] += 1

    # ── Attachment risk ───────────────────────────────────────
    for att in iocs.attachments:
        fname = att.get("filename", "")
        ext   = "." + fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
        if ext in ATTACHMENT_RISKY_EXTENSIONS:
            score += 20
            factors.append({
                "factor" : "Risky attachment extension",
                "value"  : fname,
                "impact" : "+20",
            })

    # ── Suspicious subject keywords ───────────────────────────
    PHISH_KEYWORDS = [
        "urgent", "verify", "account suspended", "click here",
        "confirm your", "password", "unusual activity", "invoice",
        "action required", "limited time", "winner", "congratulations",
        "your account", "update your", "security alert", "login attempt",
    ]
    subject_lower = iocs.subject.lower()
    hits = [kw for kw in PHISH_KEYWORDS if kw in subject_lower]
    if hits:
        score += 10
        factors.append({
            "factor" : "Phishing keywords in subject",
            "value"  : ", ".join(hits[:3]),
            "impact" : "+10",
        })

    # ── Reply-To mismatch ─────────────────────────────────────
    if iocs.reply_to and iocs.sender:
        sender_domain  = _extract_domain(iocs.sender)
        replyto_domain = _extract_domain(iocs.reply_to)
        if sender_domain and replyto_domain and sender_domain != replyto_domain:
            score += 15
            factors.append({
                "factor" : "Reply-To domain mismatch",
                "value"  : f"{sender_domain} → {replyto_domain}",
                "impact" : "+15",
            })

    # ── Received chain IPs ────────────────────────────────────
    if iocs.received_ips:
        score += min(len(iocs.received_ips) * 5, 15)
        factors.append({
            "factor" : "External IPs in received chain",
            "value"  : ", ".join(iocs.received_ips[:3]),
            "impact" : f"+{min(len(iocs.received_ips) * 5, 15)}",
        })

    # ── Cap at 100 ────────────────────────────────────────────
    score = min(score, 100)

    # ── Final verdict ─────────────────────────────────────────
    if score >= 70:   verdict = "CRITICAL"
    elif score >= 50: verdict = "HIGH"
    elif score >= 30: verdict = "MEDIUM"
    elif score >= 10: verdict = "LOW"
    else:             verdict = "CLEAN"

    return {
        "score"      : score,
        "verdict"    : verdict,
        "factors"    : factors,
        "ioc_summary": ioc_summary,
    }


def _extract_domain(email_str: str) -> str:
    """Extract domain from email address or header value."""
    import re
    match = re.search(r"@([\w\.\-]+)", email_str)
    return match.group(1).lower() if match else ""
