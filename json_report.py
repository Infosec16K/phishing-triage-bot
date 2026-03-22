"""
Email Parser — extracts IOCs from .eml files.
Handles: IPs, domains, URLs, file hashes, attachments.
Cross-platform: uses only stdlib email module.
"""

import re
import email
import hashlib
import ipaddress
from email       import policy
from email.parser import BytesParser, Parser
from pathlib     import Path
from dataclasses import dataclass, field
from typing      import List, Set


# ── IOC REGEX PATTERNS ────────────────────────────────────────

RE_IPV4    = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
RE_DOMAIN  = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)"
    r"+(?:com|net|org|io|ru|cn|de|uk|info|biz|xyz|top|site|"
    r"online|club|pw|tk|ml|ga|cf|gq|su|cc|co|me|tv|ws|mobi|"
    r"app|dev|zip|mov|phish|evil|hack)\b",
    re.IGNORECASE
)
RE_URL     = re.compile(
    r"https?://[^\s\"'<>\]){,}]+",
    re.IGNORECASE
)
RE_MD5     = re.compile(r"\b[a-fA-F0-9]{32}\b")
RE_SHA1    = re.compile(r"\b[a-fA-F0-9]{40}\b")
RE_SHA256  = re.compile(r"\b[a-fA-F0-9]{64}\b")

# Private / RFC1918 ranges — skip these
PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
]

# Domains to always skip
WHITELIST_DOMAINS = {
    "microsoft.com", "google.com", "apple.com", "amazon.com",
    "office.com", "outlook.com", "live.com", "hotmail.com",
    "yahoo.com", "gmail.com", "w3.org", "schema.org",
}


@dataclass
class EmailIOCs:
    """All extracted IOCs from a phishing email."""
    # Email metadata
    subject:   str = ""
    sender:    str = ""
    reply_to:  str = ""
    date:      str = ""
    x_mailer:  str = ""
    x_originating_ip: str = ""
    received_ips: List[str] = field(default_factory=list)

    # Extracted IOCs
    ips:        List[str] = field(default_factory=list)
    domains:    List[str] = field(default_factory=list)
    urls:       List[str] = field(default_factory=list)
    hashes:     List[str] = field(default_factory=list)
    attachments: List[dict] = field(default_factory=list)

    # Raw bodies
    body_text:  str = ""
    body_html:  str = ""

    def all_iocs(self) -> dict:
        return {
            "ips":     self.ips,
            "domains": self.domains,
            "urls":    self.urls,
            "hashes":  self.hashes,
        }

    def total_ioc_count(self) -> int:
        return len(self.ips) + len(self.domains) + len(self.urls) + len(self.hashes)


def _is_public_ip(ip_str: str) -> bool:
    """Return True if the IP is a routable public address."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return not any(addr in net for net in PRIVATE_NETS)
    except ValueError:
        return False


def _extract_ips_from_received(headers: list) -> List[str]:
    """Pull IPs from Received: header chain."""
    found = []
    for h in headers:
        matches = RE_IPV4.findall(h)
        for ip in matches:
            if _is_public_ip(ip):
                found.append(ip)
    return list(dict.fromkeys(found))  # dedupe, preserve order


def parse_email_file(path: str) -> EmailIOCs:
    """
    Parse a .eml file and extract all IOCs.

    Args:
        path: Path to the .eml file

    Returns:
        EmailIOCs dataclass populated with extracted indicators
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Email file not found: {path}")

    iocs = EmailIOCs()

    # ── parse the email ───────────────────────────────────────
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    # ── headers ───────────────────────────────────────────────
    iocs.subject  = str(msg.get("Subject", ""))
    iocs.sender   = str(msg.get("From", ""))
    iocs.reply_to = str(msg.get("Reply-To", ""))
    iocs.date     = str(msg.get("Date", ""))
    iocs.x_mailer = str(msg.get("X-Mailer", ""))
    iocs.x_originating_ip = str(msg.get("X-Originating-IP", ""))

    # ── received chain ────────────────────────────────────────
    received_headers = msg.get_all("Received") or []
    iocs.received_ips = _extract_ips_from_received(received_headers)

    # ── extract body text ─────────────────────────────────────
    for part in msg.walk():
        content_type = part.get_content_type()
        disposition  = str(part.get("Content-Disposition", ""))

        if "attachment" in disposition:
            # ── attachment ────────────────────────────────────
            filename = part.get_filename() or "unknown"
            payload  = part.get_payload(decode=True) or b""
            att = {
                "filename"   : filename,
                "content_type": content_type,
                "size_bytes" : len(payload),
                "md5"        : hashlib.md5(payload).hexdigest()    if payload else "",
                "sha256"     : hashlib.sha256(payload).hexdigest() if payload else "",
            }
            iocs.attachments.append(att)
            if att["md5"]:    iocs.hashes.append(att["md5"])
            if att["sha256"]: iocs.hashes.append(att["sha256"])

        elif content_type == "text/plain" and not iocs.body_text:
            try:
                iocs.body_text = part.get_content()
            except Exception:
                iocs.body_text = str(part.get_payload(decode=True) or "")

        elif content_type == "text/html" and not iocs.body_html:
            try:
                iocs.body_html = part.get_content()
            except Exception:
                iocs.body_html = str(part.get_payload(decode=True) or "")

    # ── combine all text to scan ──────────────────────────────
    full_text = "\n".join([
        iocs.body_text,
        iocs.body_html,
        iocs.sender,
        iocs.reply_to,
        iocs.x_originating_ip,
        "\n".join(received_headers),
    ])

    # ── extract URLs ──────────────────────────────────────────
    raw_urls = RE_URL.findall(full_text)
    iocs.urls = list(dict.fromkeys(raw_urls))  # dedupe

    # ── extract IPs ───────────────────────────────────────────
    all_ips: Set[str] = set()
    for ip in RE_IPV4.findall(full_text):
        if _is_public_ip(ip):
            all_ips.add(ip)
    # also add received chain IPs
    all_ips.update(iocs.received_ips)
    iocs.ips = sorted(all_ips)

    # ── extract domains ───────────────────────────────────────
    raw_domains = RE_DOMAIN.findall(full_text)
    seen_domains: Set[str] = set()
    for d in raw_domains:
        d_lower = d.lower()
        if d_lower not in WHITELIST_DOMAINS:
            seen_domains.add(d_lower)
    iocs.domains = sorted(seen_domains)

    # ── extract standalone hashes ─────────────────────────────
    for pattern in [RE_SHA256, RE_SHA1, RE_MD5]:
        for h in pattern.findall(full_text):
            if h not in iocs.hashes:
                iocs.hashes.append(h)

    return iocs


def parse_single_ioc(ioc: str) -> dict:
    """
    Determine the type of a single IOC string.
    Returns: {"value": ioc, "type": "ip"|"domain"|"hash_md5"|"hash_sha256"|"url"|"unknown"}
    """
    ioc = ioc.strip()

    if RE_IPV4.fullmatch(ioc):
        return {"value": ioc, "type": "ip"}
    if RE_SHA256.fullmatch(ioc):
        return {"value": ioc, "type": "hash_sha256"}
    if RE_SHA1.fullmatch(ioc):
        return {"value": ioc, "type": "hash_sha1"}
    if RE_MD5.fullmatch(ioc):
        return {"value": ioc, "type": "hash_md5"}
    if ioc.startswith("http"):
        return {"value": ioc, "type": "url"}
    if "." in ioc:
        return {"value": ioc, "type": "domain"}

    return {"value": ioc, "type": "unknown"}
