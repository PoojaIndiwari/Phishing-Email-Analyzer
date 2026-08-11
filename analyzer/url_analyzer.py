import re
from urllib.parse import urlparse


# Common URL shortening services
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
}


def is_ip_address(domain):
    """
    Check whether the domain is an IPv4 address.
    """

    ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}$"

    if not re.match(ip_pattern, domain):
        return False

    # Make sure each number is a valid IPv4 range
    parts = domain.split(".")

    return all(0 <= int(part) <= 255 for part in parts)


def analyze_url(url):
    """
    Analyze a URL for common phishing characteristics.
    Returns findings, risk score, and domain information.
    """

    findings = []
    risk_score = 0

    # Remove punctuation accidentally captured after a URL
    url = url.rstrip(".,!?;:)]}")

    parsed = urlparse(url)

    domain = parsed.netloc.lower()

    # Remove username/password portion
    if "@" in domain:
        domain = domain.split("@")[-1]

    # Remove port number
    domain = domain.split(":")[0]

    # --------------------------------
    # 1. Check for IP address
    # --------------------------------

    if is_ip_address(domain):
        findings.append(
            "URL uses an IP address instead of a domain name"
        )

        risk_score += 30

    # --------------------------------
    # 2. Check URL shortener
    # --------------------------------

    if domain in SHORTENERS:
        findings.append(
            "URL uses a known URL shortening service"
        )

        risk_score += 20

    # --------------------------------
    # 3. Check excessive subdomains
    # --------------------------------

    domain_parts = domain.split(".")

    if len(domain_parts) >= 5:
        findings.append(
            "URL contains an unusually high number of subdomains"
        )

        risk_score += 15

    # --------------------------------
    # 4. Check suspicious characters
    # --------------------------------

    suspicious_characters = [
        "@",
        "%",
        "\\",
    ]

    if any(char in url for char in suspicious_characters):
        findings.append(
            "URL contains suspicious characters"
        )

        risk_score += 10

    # --------------------------------
    # 5. Check suspicious keywords
    # --------------------------------

    suspicious_words = [
        "login",
        "verify",
        "verification",
        "secure",
        "security",
        "account",
        "password",
        "update",
        "confirm",
    ]

    url_lower = url.lower()

    matched_words = [
        word
        for word in suspicious_words
        if word in url_lower
    ]

    if matched_words:
        findings.append(
            "URL contains potentially suspicious keywords: "
            + ", ".join(matched_words)
        )

        risk_score += 10

    # --------------------------------
    # Limit risk score
    # --------------------------------

    risk_score = min(risk_score, 100)

    return {
        "url": url,
        "domain": domain,
        "risk_score": risk_score,
        "findings": findings,
    }