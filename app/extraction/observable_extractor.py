"""
Observable Extraction Module
Extracts URLs, domains, and IP addresses from email text using regex.
"""
import re
from urllib.parse import urlparse


# Regex patterns
URL_PATTERN = re.compile(
    r'https?://[^\s<>"\')\]},;]+|'
    r'www\.[^\s<>"\')\]},;]+',
    re.IGNORECASE,
)

IP_PATTERN = re.compile(
    r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
)

DOMAIN_PATTERN = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
)


def extract_urls(text: str) -> list:
    """Extract all URLs from text."""
    urls = URL_PATTERN.findall(text)
    # Clean trailing punctuation
    cleaned = []
    for url in urls:
        url = url.rstrip(".,;:!?)")
        if url not in cleaned:
            cleaned.append(url)
    return cleaned


def extract_domains(text: str, urls: list = None) -> list:
    """Extract unique domains from text and URLs."""
    domains = set()

    # Extract from URLs
    if urls:
        for url in urls:
            try:
                if not url.startswith("http"):
                    url = "http://" + url
                parsed = urlparse(url)
                if parsed.hostname:
                    domains.add(parsed.hostname.lower())
            except Exception:
                pass

    # Extract standalone domains from text
    found = DOMAIN_PATTERN.findall(text)
    for d in found:
        d_lower = d.lower()
        # Filter out common file extensions mistaken as domains
        if not d_lower.endswith((".png", ".jpg", ".gif", ".css", ".js")):
            domains.add(d_lower)

    return list(domains)


def extract_ips(text: str) -> list:
    """Extract IP addresses from text."""
    ips = IP_PATTERN.findall(text)
    return list(set(ips))


def check_ip_in_urls(urls: list) -> bool:
    """Check if any URL contains an IP address instead of a domain."""
    for url in urls:
        try:
            if not url.startswith("http"):
                url = "http://" + url
            parsed = urlparse(url)
            hostname = parsed.hostname or ""
            if IP_PATTERN.match(hostname):
                return True
        except Exception:
            pass
    return False


def extract_all(text: str) -> dict:
    """
    Extract all observables from email text.
    Returns structured output with URLs, domains, IPs, and domain analysis.
    """
    urls = extract_urls(text)
    domains = extract_domains(text, urls)
    ips = extract_ips(text)
    ip_in_url = check_ip_in_urls(urls)
    domain_analysis = analyze_domains(domains, urls)

    return {
        "urls": urls,
        "domains": domains,
        "ips": ips,
        "ip_in_url": ip_in_url,
        "url_count": len(urls),
        "domain_count": len(domains),
        "ip_count": len(ips),
        "domain_analysis": domain_analysis,
    }


# ─── Domain Trust & Suspicion Engine ─────────────────────────────────────

# Trusted domains — major legitimate companies
TRUSTED_DOMAINS = {
    "microsoft.com", "google.com", "amazon.com", "paypal.com",
    "apple.com", "netflix.com", "facebook.com", "meta.com",
    "linkedin.com", "twitter.com", "x.com", "github.com",
    "dropbox.com", "adobe.com", "salesforce.com", "zoom.us",
    "slack.com", "spotify.com", "instagram.com", "youtube.com",
    "yahoo.com", "outlook.com", "live.com", "hotmail.com",
    "gmail.com", "icloud.com", "chase.com", "bankofamerica.com",
    "wellsfargo.com", "citibank.com", "americanexpress.com",
}

# Suspicious TLDs commonly used in phishing
SUSPICIOUS_TLDS = {
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".buzz",
    ".club", ".online", ".site", ".icu", ".work", ".click",
    ".link", ".info", ".bid", ".win", ".review", ".stream",
    ".racing", ".download", ".loan", ".trade", ".party",
}

# Brand names that phishers impersonate
BRAND_NAMES = [
    "microsoft", "google", "amazon", "paypal", "apple", "netflix",
    "facebook", "linkedin", "instagram", "dropbox", "adobe",
    "chase", "wellsfargo", "bankofamerica", "citibank", "amex",
]

# Leet-speak substitutions
LEET_MAP = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
    "7": "t", "8": "b", "@": "a",
}


def _get_root_domain(domain: str) -> str:
    """Extract the root domain (e.g., 'mail.google.com' → 'google.com')."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain.lower()


def is_trusted_domain(domain: str) -> bool:
    """Check if a domain (or its root) is in the trusted whitelist."""
    root = _get_root_domain(domain)
    return root in TRUSTED_DOMAINS


def _decode_leet(text: str) -> str:
    """Convert leet-speak characters back to normal letters."""
    result = []
    for ch in text:
        result.append(LEET_MAP.get(ch, ch))
    return "".join(result)


def check_domain_suspicious(domain: str) -> dict:
    """
    Analyze a domain for suspicious patterns.
    Returns a dict with flags and reasons.
    """
    domain_lower = domain.lower()
    root = _get_root_domain(domain_lower)
    flags = []
    is_suspicious = False

    # 1) Trusted domain — not suspicious
    if root in TRUSTED_DOMAINS:
        return {
            "domain": domain,
            "is_trusted": True,
            "is_suspicious": False,
            "flags": [],
        }

    # 2) Check for leet-speak / number substitution trying to mimic a brand
    decoded = _decode_leet(domain_lower)
    for brand in BRAND_NAMES:
        if brand in decoded and brand not in domain_lower:
            flags.append(f"Leet-speak detected: '{domain}' mimics '{brand}'")
            is_suspicious = True

    # 3) Check for brand name in subdomain but different root domain
    #    e.g., "microsoft.verify-login.net" — "microsoft" appears but root is verify-login.net
    parts = domain_lower.split(".")
    if len(parts) >= 3:
        subdomain_part = ".".join(parts[:-2])
        for brand in BRAND_NAMES:
            if brand in subdomain_part and brand not in root:
                flags.append(f"Brand '{brand}' in subdomain but root domain is '{root}'")
                is_suspicious = True

    # 4) Excessive subdomains (more than 3 levels)
    if len(parts) > 3:
        flags.append(f"Excessive subdomain depth ({len(parts)} levels)")
        is_suspicious = True

    # 5) Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if domain_lower.endswith(tld):
            flags.append(f"Suspicious TLD: '{tld}'")
            is_suspicious = True
            break

    # 6) Very long domain name (obfuscation attempt)
    if len(domain_lower) > 40:
        flags.append("Unusually long domain name (possible obfuscation)")
        is_suspicious = True

    # 7) Hyphen-heavy domains (e.g., "secure-login-paypal-verify.com")
    hyphen_count = domain_lower.count("-")
    if hyphen_count >= 3:
        flags.append(f"Excessive hyphens in domain ({hyphen_count})")
        is_suspicious = True

    return {
        "domain": domain,
        "is_trusted": False,
        "is_suspicious": is_suspicious,
        "flags": flags,
    }


def analyze_domains(domains: list, urls: list = None) -> dict:
    """
    Analyze all extracted domains for trust and suspicion.
    Returns summary with trusted/suspicious lists and per-domain details.
    """
    trusted = []
    suspicious = []
    neutral = []
    details = []

    all_domains = set(domains or [])

    # Also extract domains from URLs directly
    if urls:
        for url in urls:
            try:
                if not url.startswith("http"):
                    url = "http://" + url
                parsed = urlparse(url)
                if parsed.hostname:
                    all_domains.add(parsed.hostname.lower())
            except Exception:
                pass

    for domain in all_domains:
        # Skip IP addresses
        if IP_PATTERN.match(domain):
            continue

        result = check_domain_suspicious(domain)
        details.append(result)

        if result["is_trusted"]:
            trusted.append(domain)
        elif result["is_suspicious"]:
            suspicious.append(domain)
        else:
            neutral.append(domain)

    return {
        "trusted": trusted,
        "suspicious": suspicious,
        "neutral": neutral,
        "details": details,
        "has_trusted": len(trusted) > 0,
        "has_suspicious": len(suspicious) > 0,
        "trusted_count": len(trusted),
        "suspicious_count": len(suspicious),
    }

