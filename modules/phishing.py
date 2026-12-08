# CyberShield - Phishing Detection Module
# Member 2: Phishing Detection

import re
import ipaddress
from urllib.parse import urlparse


MAX_MESSAGE_LENGTH = 5000

SUSPICIOUS_KEYWORDS = [
    "password", "otp", "bank account", "verify account",
    "credit card", "personal information", "login details",
    "pin number"
]

URGENT_WORDS = [
    "immediately", "urgent", "hurry", "act now",
    "within 24 hours", "expires today"
]

THREAT_WORDS = [
    "account blocked", "account is blocked",
    "account suspended", "account is suspended",
    "legal action", "police case", "arrest warrant",
    "account terminated"
]

DECEPTIVE_PATTERNS = [
    "you have won a prize", "claim your reward",
    "free gift", "verify your identity", "send money",
    "pay processing fee", "share your otp",
    "click the link to claim", "your kyc has expired",
    "we are from your bank"
]


def extract_urls(message):
    """Extract URL-like strings, including malformed URLs."""

    pattern = re.compile(
        r"""(?i)\b(?:[a-z][a-z0-9+.-]*://[^\s<>"']*|"""
        r"""[a-z][a-z0-9+.-]*:/[^\s<>"']*|"""
        r"""www\.[^\s<>"']*)"""
    )

    urls = pattern.findall(message)

    cleaned = []
    for url in urls:
        url = url.rstrip(".,!?;:)]}")
        if url and url not in cleaned:
            cleaned.append(url)

    return cleaned


def is_valid_url(url):
    """Validate the format of an HTTP or HTTPS URL."""

    try:
        if url.lower().startswith("www."):
            url = "https://" + url

        parsed = urlparse(url)

        if parsed.scheme.lower() not in ("http", "https"):
            return False

        hostname = parsed.hostname

        if not hostname or len(hostname) > 253:
            return False

        # Valid IP addresses are accepted as valid formats.
        try:
            ipaddress.ip_address(hostname)
            return True
        except ValueError:
            pass

        labels = hostname.split(".")

        if len(labels) < 2:
            return False

        for label in labels:
            if (
                not label
                or len(label) > 63
                or not re.fullmatch(
                    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?",
                    label
                )
            ):
                return False

        if not re.fullmatch(r"[a-zA-Z]{2,}", labels[-1]):
            return False

        if parsed.port is not None:
            if not 1 <= parsed.port <= 65535:
                return False

        return True

    except (ValueError, TypeError):
        return False


def analyze_phishing(message):

    # 1. Validate input
    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    if not message.strip():
        raise ValueError("Message cannot be empty.")

    if len(message) > MAX_MESSAGE_LENGTH:
        raise ValueError(
            "Message exceeds the maximum allowed length of 5000 characters."
        )

    risk_score = 0
    detected_patterns = []
    explanations = []

    message = message.lower()

    # 2. Suspicious keywords
    if any(word in message for word in SUSPICIOUS_KEYWORDS):
        risk_score += 25
        detected_patterns.append("Suspicious request")
        explanations.append(
            "Message contains suspicious keywords requesting "
            "sensitive information such as passwords, OTPs or bank details."
        )

    # 3. Urgent language
    if any(word in message for word in URGENT_WORDS):
        risk_score += 25
        detected_patterns.append("Urgent language")
        explanations.append(
            "Message uses urgent language to pressure the recipient "
            "into acting quickly."
        )

    # 4. Threatening language
    matched_threats = [
        word for word in THREAT_WORDS if word in message
    ]

    if matched_threats:
        threat_score = min(len(matched_threats) * 20, 40)
        risk_score += threat_score
        detected_patterns.append("Threatening language")
        explanations.append(
            "Message contains threatening language intended to "
            "frighten or force the recipient to act."
        )

    # 5. Deceptive patterns
    if any(word in message for word in DECEPTIVE_PATTERNS):
        risk_score += 35
        detected_patterns.append("Deceptive message pattern")
        explanations.append(
            "Message contains deceptive claims such as fake prizes, "
            "rewards, identity verification or payment requests."
        )

    # 6. URL detection and validation
    urls = extract_urls(message)

    for url in urls:

        # Check malformed URLs first
        if not is_valid_url(url):
            risk_score += 30
            detected_patterns.append("Invalid URL")
            explanations.append(
                f"The URL '{url}' has an invalid or malformed format."
            )
            continue

        # Preserve original URL scoring
        if url.startswith("www."):
            url = "http://" + url

        try:
            parsed_url = urlparse(url)
            hostname = parsed_url.hostname
        except ValueError:
            hostname = None
            parsed_url = None

        suspicious_url = False
        url_score = 20
        url_reasons = []

        if not hostname:
            suspicious_url = True
            url_reasons.append(
                "URL has an invalid or missing hostname"
            )

        else:
            hostname = hostname.lower()

            if parsed_url.scheme != "https":
                suspicious_url = True
                url_score = max(url_score, 30)
                url_reasons.append(
                    "URL uses HTTP instead of HTTPS"
                )

            try:
                ipaddress.ip_address(hostname)
                suspicious_url = True
                url_score = max(url_score, 40)
                url_reasons.append(
                    "URL uses an IP address instead of a domain"
                )
            except ValueError:
                pass

            if hostname.count(".") >= 3:
                suspicious_url = True
                url_reasons.append(
                    "URL contains excessive subdomains"
                )

            if "@" in parsed_url.netloc:
                suspicious_url = True
                url_reasons.append(
                    "URL contains a potentially misleading @ symbol"
                )

            if any(
                word in hostname
                for word in ["login", "verify", "secure", "account"]
            ):
                suspicious_url = True
                url_reasons.append(
                    "URL contains suspicious keywords in its hostname"
                )

            if len(url) > 100:
                suspicious_url = True
                url_reasons.append("URL is unusually long")

        if suspicious_url:
            risk_score += url_score
            detected_patterns.append("Suspicious URL structure")
            explanations.append(
                "Suspicious URL characteristics detected: "
                + "; ".join(url_reasons) + "."
            )
            break

    # 7. Limit score
    risk_score = min(risk_score, 100)

    # 8. Risk level
    if risk_score >= 76:
        risk_level = "Critical"
    elif risk_score >= 51:
        risk_level = "High"
    elif risk_score >= 26:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    # 9. Recommendations
    if risk_score >= 26:
        recommendations = [
            "Do not share personal information",
            "Verify the source",
            "Do not click suspicious links",
            "Never share OTPs or passwords"
        ]
    else:
        recommendations = [
            "Always verify unknown senders",
            "Never share OTPs or passwords",
            "Be careful when opening unknown links"
        ]

    if "Invalid URL" in detected_patterns:
        recommendations.append(
            "Do not open malformed URLs. Verify the link before proceeding."
        )

    # 10. Return result
    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "detected_patterns": detected_patterns,
        "explanations": explanations,
        "recommendations": recommendations
    }