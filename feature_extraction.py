"""
feature_extraction.py
----------------------
Converts a raw URL string into a fixed-length numeric feature vector.
These are classic "lexical" phishing-detection features used in academic
datasets (UCI Phishing Websites Dataset, Kaggle phishing datasets, etc.)
No network request is made — everything is derived from the URL text
itself, which keeps prediction instant and safe.
"""

import re
import math
from urllib.parse import urlparse

SHORTENERS = {
    "bit.ly", "goo.gl", "tinyurl.com", "ow.ly", "t.co", "is.gd",
    "buff.ly", "adf.ly", "shorte.st", "cutt.ly", "rb.gy", "tiny.cc"
}

SUSPICIOUS_WORDS = [
    "login", "verify", "account", "secure", "update", "confirm",
    "signin", "banking", "password", "ebayisapi", "webscr", "paypal",
    "billing", "suspend", "limited", "security", "reset", "unlock"
]

IP_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def extract_features(url: str) -> dict:
    url = url.strip()
    if not re.match(r"^[a-zA-Z]+://", url):
        url = "http://" + url  # allow user to type without scheme

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    full = url

    domain_parts = hostname.split(".") if hostname else []
    # crude subdomain count: anything before the registrable domain (last 2 labels)
    subdomain_count = max(len(domain_parts) - 2, 0)

    features = {
        "length_url": len(full),
        "length_hostname": len(hostname),
        "count_dots": full.count("."),
        "count_hyphens": full.count("-"),
        "count_at": full.count("@"),
        "count_question": full.count("?"),
        "count_percent": full.count("%"),
        "count_ampersand": full.count("&"),
        "count_equal": full.count("="),
        "count_underscore": full.count("_"),
        "count_slash": full.count("/"),
        "count_digits_url": sum(c.isdigit() for c in full),
        "ratio_digits_url": sum(c.isdigit() for c in full) / len(full) if full else 0,
        "has_ip": 1 if IP_PATTERN.match(hostname) else 0,
        "has_https_token_in_domain": 1 if "https" in hostname.lower() or "http" in hostname.lower() else 0,
        "nb_www": 1 if hostname.lower().startswith("www.") else 0,
        "nb_subdomains": subdomain_count,
        "prefix_suffix_hyphen": 1 if "-" in hostname else 0,
        "is_shortened": 1 if hostname.lower() in SHORTENERS else 0,
        "abnormal_port": 1 if parsed.port not in (None, 80, 443) else 0,
        "path_length": len(path),
        "count_suspicious_words": sum(1 for w in SUSPICIOUS_WORDS if w in full.lower()),
        "uses_https": 1 if parsed.scheme == "https" else 0,
        "hostname_entropy": round(_shannon_entropy(hostname), 3),
        "tld_length": len(domain_parts[-1]) if domain_parts else 0,
        "digits_in_hostname": sum(c.isdigit() for c in hostname),
    }
    return features


FEATURE_NAMES = list(extract_features("http://example.com").keys())

if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "http://verify-paypal-login.secure-update.com/account?id=123",
        "http://192.168.1.1/wp-admin/login.php",
        "https://bit.ly/3xKp9aQ",
    ]
    for u in test_urls:
        print(u)
        print(extract_features(u))
        print()
