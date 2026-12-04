# CyberShield - Phishing Detection Module

import re
from urllib.parse import urlparse


# Suspicious keywords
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


# Urgent words
URGENT_WORDS = [
    "immediately",
    "urgent",
    "hurry",
    "act now",
    "within 24 hours",
    "expires today"
]


# Threatening words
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


# Deceptive message patterns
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

    risk_score = 0
    detected_patterns = []

    message = message.lower()

    # Check suspicious keywords
    if any(word in message for word in SUSPICIOUS_KEYWORDS):
        risk_score += 25
        detected_patterns.append("Suspicious request")

    # Check urgent language
    if any(word in message for word in URGENT_WORDS):
        risk_score += 25
        detected_patterns.append("Urgent language")

    # Check threatening language
    matched_threats = [
        word for word in THREAT_WORDS if word in message
    ]

    if matched_threats:
        risk_score += min(len(matched_threats) * 20, 40)
        detected_patterns.append("Threatening language")

    # Check deceptive message patterns
    if any(word in message for word in DECEPTIVE_PATTERNS):
        risk_score += 35
        detected_patterns.append("Deceptive message pattern")

    # Check URLs for suspicious structures
    urls = re.findall(r'https?://[^\s]+|www\.[^\s]+', message)

    for url in urls:

        url = url.rstrip(".,!?;:)")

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

        if not hostname:
            suspicious_url = True

        else:
            hostname = hostname.lower()

            # Check HTTP instead of HTTPS
            if parsed_url.scheme != "https":
                suspicious_url = True
                url_score = max(url_score, 30)

            # Check IP address instead of domain
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
                suspicious_url = True
                url_score = max(url_score, 40)

            # Check excessive subdomains
            if hostname.count(".") >= 3:
                suspicious_url = True

            # Check misleading @ symbol
            if "@" in parsed_url.netloc:
                suspicious_url = True

            # Check suspicious URL keywords
            if any(word in hostname for word in
                   ["login", "verify", "secure", "account"]):
                suspicious_url = True

            # Check unusual URL length
            if len(url) > 100:
                suspicious_url = True

        if suspicious_url:
            risk_score += url_score
            detected_patterns.append("Suspicious URL structure")
            break

    # Limit risk score to 100
    risk_score = min(risk_score, 100)

    # Determine risk level
    if risk_score >= 76:
        risk_level = "Critical"
    elif risk_score >= 51:
        risk_level = "High"
    elif risk_score >= 26:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    # Generate recommendations
    if risk_score >= 26:
        recommendations = [
            "Do not share personal information",
            "Verify the source",
            "Do not click suspicious links"
        ]
    else:
        recommendations = [
            "Always verify unknown senders",
            "Never share OTP or passwords"
        ]

    # Return results
    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "detected_patterns": detected_patterns,
        "recommendations": recommendations
    }