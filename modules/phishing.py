# CyberShield - Phishing Detection Module
# Member 2: Phishing Detection

import re
import ipaddress
from urllib.parse import urlparse


# Maximum allowed message length
MAX_MESSAGE_LENGTH = 5000


# 1. Suspicious keywords
SUSPICIOUS_KEYWORDS = [
    "password",
    "otp",
    "bank account",
    "verify account",
    "credit card",
    "personal information",
    "login details",
    "pin number"
]


# 2. Urgent words
URGENT_WORDS = [
    "immediately",
    "urgent",
    "hurry",
    "act now",
    "within 24 hours",
    "expires today"
]


# 3. Threatening words
THREAT_WORDS = [
    "account blocked",
    "account is blocked",
    "account suspended",
    "account is suspended",
    "legal action",
    "police case",
    "arrest warrant",
    "account terminated"
]


# 4. Deceptive message patterns
DECEPTIVE_PATTERNS = [
    "you have won a prize",
    "claim your reward",
    "free gift",
    "verify your identity",
    "send money",
    "pay processing fee",
    "share your otp",
    "click the link to claim",
    "your kyc has expired",
    "we are from your bank"
]


def analyze_phishing(message):

    # 5. Validate input before processing
    if not isinstance(message, str):
        raise TypeError("Message must be a string.")

    if not message.strip():
        raise ValueError("Message cannot be empty.")

    if len(message) > MAX_MESSAGE_LENGTH:
        raise ValueError(
            "Message exceeds the maximum allowed length of 5000 characters."
        )

    # Start analysis only after validation
    risk_score = 0
    detected_patterns = []
    explanations = []

    message = message.lower()

    # 6. Check suspicious keywords
    if any(word in message for word in SUSPICIOUS_KEYWORDS):
        risk_score += 25

        detected_patterns.append("Suspicious request")

        explanations.append(
            "Message contains suspicious keywords requesting "
            "sensitive information such as passwords, OTPs or bank details."
        )

    # 7. Check urgent language
    if any(word in message for word in URGENT_WORDS):
        risk_score += 25

        detected_patterns.append("Urgent language")

        explanations.append(
            "Message uses urgent language to pressure the recipient "
            "into acting quickly."
        )

    # 8. Check threatening language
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

    # 9. Check deceptive message patterns
    if any(word in message for word in DECEPTIVE_PATTERNS):
        risk_score += 35

        detected_patterns.append("Deceptive message pattern")

        explanations.append(
            "Message contains deceptive claims such as fake prizes, "
            "rewards, identity verification or payment requests."
        )

    # 10. Extract URLs from the message
    urls = re.findall(
        r'https?://[^\s]+|www\.[^\s]+',
        message
    )

    # 11. Check suspicious URL structures
    for url in urls:

        url = url.rstrip(".,!?;:)")

        if url.startswith("www."):
            url = "http://" + url

        try:
            parsed_url = urlparse(url)
            hostname = parsed_url.hostname

        except ValueError:
            parsed_url = None
            hostname = None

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

            # Check insecure HTTP protocol
            if parsed_url.scheme != "https":
                suspicious_url = True
                url_score = max(url_score, 30)
                url_reasons.append(
                    "URL uses HTTP instead of HTTPS"
                )

            # Check IP address instead of domain name
            try:
                ipaddress.ip_address(hostname)
                suspicious_url = True
                url_score = max(url_score, 40)
                url_reasons.append(
                    "URL uses an IP address instead of a domain"
                )

            except ValueError:
                pass

            # Check excessive subdomains
            if hostname.count(".") >= 3:
                suspicious_url = True
                url_reasons.append(
                    "URL contains excessive subdomains"
                )

            # Check misleading @ symbol
            if "@" in parsed_url.netloc:
                suspicious_url = True
                url_reasons.append(
                    "URL contains a potentially misleading @ symbol"
                )

            # Check suspicious words in hostname
            if any(
                word in hostname
                for word in ["login", "verify", "secure", "account"]
            ):
                suspicious_url = True
                url_reasons.append(
                    "URL contains suspicious keywords in its hostname"
                )

            # Check unusual URL length
            if len(url) > 100:
                suspicious_url = True
                url_reasons.append(
                    "URL is unusually long"
                )

        if suspicious_url:
            risk_score += url_score

            detected_patterns.append(
                "Suspicious URL structure"
            )

            explanations.append(
                "Suspicious URL characteristics detected: "
                + "; ".join(url_reasons)
                + "."
            )

            # Avoid counting multiple suspicious URLs repeatedly
            break

    # 12. Limit risk score to 100
    risk_score = min(risk_score, 100)

    # 13. Determine risk level
    # 0-25: Low
    # 26-50: Medium
    # 51-75: High
    # 76-100: Critical

    if risk_score >= 76:
        risk_level = "Critical"

    elif risk_score >= 51:
        risk_level = "High"

    elif risk_score >= 26:
        risk_level = "Medium"

    else:
        risk_level = "Low"

    # 14. Generate recommendations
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

    # 15. Return analysis results
    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "detected_patterns": detected_patterns,
        "explanations": explanations,
        "recommendations": recommendations
    }