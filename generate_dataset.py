"""
generate_dataset.py
--------------------
Builds a labeled URL dataset (legit_or_phishing.csv) by generating realistic
synthetic URLs that follow well-documented patterns from real phishing
campaigns and legitimate sites. This lets the project run fully offline.

IMPORTANT: For a stronger, production-grade model, replace/augment this
with a REAL public dataset such as:
  - UCI Phishing Websites Dataset: https://archive.ics.uci.edu/dataset/327/phishing+websites
  - Kaggle "Phishing URL Dataset": https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset
  - PhishTank verified feed: https://phishtank.org/developer_info.php
  - Mendeley "Phishing URL Dataset": https://data.mendeley.com/datasets/72ptz43s9v/1
Just drop the CSV into data/ and adjust train_model.py's column names.
"""

import random
import csv
from feature_extraction import extract_features, FEATURE_NAMES

random.seed(42)

LEGIT_DOMAINS = [
    "google.com", "github.com", "wikipedia.org", "amazon.com", "microsoft.com",
    "apple.com", "stackoverflow.com", "linkedin.com", "reddit.com", "nytimes.com",
    "bbc.com", "python.org", "mozilla.org", "cloudflare.com", "netflix.com",
    "spotify.com", "dropbox.com", "salesforce.com", "adobe.com", "irs.gov",
    "harvard.edu", "mit.edu", "who.int", "un.org", "wordpress.org",
]

LEGIT_PATHS = [
    "", "/", "/about", "/products", "/login", "/docs/api", "/blog/2025/news",
    "/search?q=python", "/user/settings", "/help/faq", "/contact",
    "/articles/technology", "/store/checkout", "/account/profile",
]

PHISH_BRANDS = ["paypal", "netflix", "amazon", "apple", "microsoft", "bankofamerica",
                "wellsfargo", "chase", "facebook", "instagram", "irs", "dhl", "fedex"]

PHISH_WORDS = ["verify", "secure", "update", "confirm", "login", "account",
               "signin", "billing", "suspend", "reset-password", "limited-access"]

SUSPICIOUS_TLDS = ["tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "info"]

SHORTENERS = ["bit.ly", "tinyurl.com", "is.gd", "cutt.ly", "rb.gy", "t.co"]


def random_string(n):
    return "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=n))


def gen_legit_url():
    domain = random.choice(LEGIT_DOMAINS)
    path = random.choice(LEGIT_PATHS)
    scheme = "https"
    www = "www." if random.random() < 0.5 else ""
    return f"{scheme}://{www}{domain}{path}"


def gen_phishing_url():
    style = random.choice(["typosquat", "subdomain_spoof", "ip", "shortener", "random_suspicious"])
    brand = random.choice(PHISH_BRANDS)
    word = random.choice(PHISH_WORDS)

    if style == "typosquat":
        # e.g. paypa1-secure.com, amaz0n-verify.net
        typo = brand.replace("a", "4", 1) if "a" in brand else brand + "1"
        tld = random.choice(SUSPICIOUS_TLDS + ["com", "net"])
        return f"http://{typo}-{word}.{tld}/{word}/{random_string(6)}"

    if style == "subdomain_spoof":
        # e.g. http://secure-login.paypal.account-verify.xyz
        tld = random.choice(SUSPICIOUS_TLDS)
        return f"http://{word}.{brand}.{random_string(5)}-{word}.{tld}/login"

    if style == "ip":
        ip = ".".join(str(random.randint(1, 254)) for _ in range(4))
        return f"http://{ip}/{brand}/{word}.php?id={random.randint(1000,9999)}"

    if style == "shortener":
        short = random.choice(SHORTENERS)
        return f"http://{short}/{random_string(7)}"

    # random_suspicious
    tld = random.choice(SUSPICIOUS_TLDS)
    return f"http://{brand}{random_string(4)}-{word}.{tld}/{word}-{random_string(8)}.html"


def build_dataset(n_per_class=1500, out_path="data/legit_or_phishing.csv"):
    rows = []
    for _ in range(n_per_class):
        url = gen_legit_url()
        feats = extract_features(url)
        feats["label"] = 0  # 0 = legitimate
        feats["url"] = url
        rows.append(feats)

    for _ in range(n_per_class):
        url = gen_phishing_url()
        feats = extract_features(url)
        feats["label"] = 1  # 1 = phishing/suspicious
        feats["url"] = url
        rows.append(feats)

    random.shuffle(rows)

    fieldnames = ["url"] + FEATURE_NAMES + ["label"]
    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Wrote {len(rows)} rows to {out_path}")


if __name__ == "__main__":
    build_dataset()
