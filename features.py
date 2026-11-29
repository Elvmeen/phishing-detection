"""URL feature extraction used by the phishing classifier."""
import ipaddress
import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = {
    "account", "alert", "auth", "billing", "confirm", "free", "gift",
    "invoice", "login", "password", "payment", "recover", "secure",
    "security", "signin", "support", "update", "verify", "wallet",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy"}
BRANDS = {"paypal", "google", "microsoft", "apple", "amazon", "netflix", "facebook", "instagram", "linkedin", "github"}


def extract_features(raw_url: str) -> dict:
    value = (raw_url or "").strip()
    candidate = value if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value) else "http://" + value
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    tokens = set(re.findall(r"[a-z0-9]+", (host + " " + path + " " + query).lower()))
    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except ValueError:
        has_ip = 0
    try:
        port_present = int(parsed.port is not None)
    except ValueError:
        port_present = 1
    host_labels = [part for part in host.split(".") if part]
    brand_in_host = int(any(brand in host for brand in BRANDS))
    registered_part = host_labels[-2] if len(host_labels) >= 2 else host
    brand_in_registered_part = int(registered_part in BRANDS)
    brand_lookalike_domain = int(any(brand in registered_part and registered_part != brand for brand in BRANDS))
    suspicious_host_word_count = sum(word in set(re.findall(r"[a-z0-9]+", host)) for word in SUSPICIOUS_WORDS)
    return {
        "url_length": len(value),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": value.count("."),
        "hyphen_count": value.count("-"),
        "digit_count": sum(ch.isdigit() for ch in value),
        "at_count": value.count("@"),
        "slash_count": value.count("/"),
        "equals_count": value.count("="),
        "uses_https": int(parsed.scheme.lower() == "https"),
        "has_ip_address": has_ip,
        "has_punycode": int("xn--" in host),
        "suspicious_word_count": sum(word in tokens for word in SUSPICIOUS_WORDS),
        "is_shortener": int(host in SHORTENERS),
        "subdomain_count": max(0, len(host_labels) - 2),
        "has_port": port_present,
        "brand_mentioned": brand_in_host,
        "brand_in_domain": brand_in_registered_part,
        "brand_lookalike_domain": brand_lookalike_domain,
        "suspicious_host_word_count": suspicious_host_word_count,
        "has_at_symbol": int("@" in value),
    }
