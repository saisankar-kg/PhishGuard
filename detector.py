"""
PhishGuard heuristic URL detector.
Scores a URL across a set of lexical/structural features and returns
a risk label + per-feature breakdown.
"""

import re
import math
from urllib.parse import urlparse, unquote


# Known URL shortener domains!
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "short.io", "tiny.cc", "cutt.ly",
    "rb.gy", "shorturl.at", "snip.ly",
}

# High-signal phishing keywords!
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification",
    "account", "update", "secure", "security", "banking",
    "paypal", "password", "credential", "confirm", "submit",
    "wallet", "checkout", "ebay", "amazon", "apple", "microsoft",
    "support", "helpdesk", "suspended", "locked", "unusual",
    "alert", "warning", "urgent",
]


def _entropy(s: str) -> float:
    """Shannon entropy of a string — high entropy suggests randomness/obfuscation."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((v / length) * math.log2(v / length) for v in freq.values())


def extract_features(url: str) -> dict:
    """
    Extract a flat dict of boolean/numeric features from a URL.
    All features are interpretable and used directly in scoring.
    """
    raw_url = url.strip()
    decoded_url = unquote(raw_url).lower()

    try:
        parsed = urlparse(raw_url if "://" in raw_url else "http://" + raw_url)
    except Exception:
        return {}

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path.lower()
    query = parsed.query.lower()
    full = decoded_url

    # Strip port from netloc for domain analysis!
    domain = netloc.split(":")[0] if ":" in netloc else netloc

    # Remove www. prefix for cleaner analysis!
    clean_domain = domain[4:] if domain.startswith("www.") else domain

    # Subdomain list (everything except the registrable domain — last 2 parts)!
    parts = clean_domain.split(".")
    subdomains = parts[:-2] if len(parts) > 2 else []

    features = {}

    #  Structural!
    features["url_length"] = len(raw_url)
    features["domain_length"] = len(clean_domain)
    features["path_length"] = len(path)
    features["num_dots"] = raw_url.count(".")
    features["num_hyphens"] = raw_url.count("-")
    features["num_underscores"] = raw_url.count("_")
    features["num_slashes"] = raw_url.count("/")
    features["num_at_symbols"] = raw_url.count("@")
    features["num_query_params"] = len(query.split("&")) if query else 0
    features["path_depth"] = len([p for p in path.split("/") if p])

    # --- Domain ---
    features["num_subdomains"] = len(subdomains)
    features["hyphen_in_domain"] = "-" in clean_domain
    features["digits_in_domain"] = sum(c.isdigit() for c in clean_domain)
    features["domain_entropy"] = round(_entropy(clean_domain), 3)

    #IP address as hostname!
    ipv4_pattern = re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}$"
    )
    features["ip_in_url"] = bool(ipv4_pattern.match(domain))

    #Protocol!
    features["uses_https"] = scheme == "https"
    features["uses_http"] = scheme == "http"

    #Obfuscation signals!
    features["has_at_redirect"] = "@" in netloc  # http://legit@evil.com
    features["has_double_slash"] = "//" in path  # double-slash redirect trick
    features["has_hex_encoding"] = "%" in raw_url
    features["has_data_uri"] = raw_url.startswith("data:")

    #URL shortener!
    features["is_url_shortener"] = clean_domain in URL_SHORTENERS or domain in URL_SHORTENERS

    #Keyword presence!
    keyword_hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full]
    features["suspicious_keyword_count"] = len(keyword_hits)
    features["suspicious_keywords_found"] = keyword_hits[:5]  # cap for display

    #TLD!
    tld = parts[-1] if parts else ""
    features["tld"] = tld
    features["suspicious_tld"] = tld in {
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club",
        "online", "site", "icu", "buzz", "work",
    }

    return features


def score_url(features: dict) -> tuple[int, str, list[str]]:
    """
    Return (score 0-100, label, list of triggered reasons).
    Score bands:  0-30 → Safe   31-60 → Suspicious   61-100 → Phishing
    """
    score = 0
    reasons = []

    def add(points: int, reason: str):
        nonlocal score
        score += points
        reasons.append(reason)

    if features.get("ip_in_url"):
        add(20, "IP address used instead of domain name")

    if features.get("is_url_shortener"):
        add(18, "URL shortener service detected")

    if features.get("has_at_redirect"):
        add(15, "@ in URL — possible redirect attack")

    if features.get("has_data_uri"):
        add(20, "data: URI scheme — likely embedded payload")

    url_len = features.get("url_length", 0)
    if url_len > 100:
        add(12, f"Unusually long URL ({url_len} chars)")
    elif url_len > 75:
        add(6, f"Long URL ({url_len} chars)")

    num_dots = features.get("num_dots", 0)
    if num_dots > 6:
        add(10, f"Excessive dots in URL ({num_dots})")
    elif num_dots > 4:
        add(5, f"High dot count ({num_dots})")

    num_sub = features.get("num_subdomains", 0)
    if num_sub >= 4:
        add(12, f"Many subdomains ({num_sub}) — typical of impersonation")
    elif num_sub >= 2:
        add(5, f"Multiple subdomains ({num_sub})")

    if features.get("hyphen_in_domain"):
        add(5, "Hyphen in domain name (brand spoofing signal)")

    kw_count = features.get("suspicious_keyword_count", 0)
    kw_hits = features.get("suspicious_keywords_found", [])
    if kw_count >= 3:
        add(15, f"Multiple phishing keywords: {', '.join(kw_hits)}")
    elif kw_count >= 1:
        add(7, f"Phishing keyword(s): {', '.join(kw_hits)}")

    if features.get("suspicious_tld"):
        add(10, f"High-risk TLD: .{features.get('tld')}")

    if features.get("uses_http") and not features.get("uses_https"):
        add(5, "HTTP (no encryption) — not necessarily phishing but a risk signal")

    if features.get("has_hex_encoding"):
        add(6, "Percent-encoded characters — potential obfuscation")

    if features.get("has_double_slash"):
        add(8, "Double slash in path — possible open redirect")

    digits = features.get("digits_in_domain", 0)
    if digits >= 5:
        add(8, f"High digit count in domain ({digits})")

    entropy = features.get("domain_entropy", 0)
    if entropy > 3.8:
        add(8, f"High domain entropy ({entropy:.2f}) — likely random/generated")

    path_depth = features.get("path_depth", 0)
    if path_depth > 6:
        add(5, f"Deep URL path ({path_depth} levels)")

    score = min(score, 100)

    if score <= 30:
        label = "safe"
    elif score <= 60:
        label = "suspicious"
    else:
        label = "phishing"

    return score, label, reasons


def analyse(url: str) -> dict:
    """Top-level function: returns the full analysis payload."""
    if not url or not url.strip():
        return {"error": "Empty URL"}

    features = extract_features(url)
    if not features:
        return {"error": "Could not parse URL"}

    score, label, reasons = score_url(features)

    return {
        "url": url,
        "score": score,
        "label": label,
        "reasons": reasons,
        "features": {
            k: v for k, v in features.items()
            if k != "suspicious_keywords_found"  # already in reasons
        },
    }
