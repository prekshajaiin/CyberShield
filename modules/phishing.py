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
    "account suspended",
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
    explanations = []

    message = message.lower()

    # Check suspicious keywords
    if any(word in message for word in SUSPICIOUS_KEYWORDS):
        risk_score += 25
        detected_patterns.append("Suspicious request")
        explanations.append(
    "Message contains suspicious keywords requesting sensitive information."
)


    # Check urgent language
    if any(word in message for word in URGENT_WORDS):
        risk_score += 25
        detected_patterns.append("Urgent language")
        explanations.append(
    "Message uses urgent language to pressure the recipient into acting quickly."
)

    # Check threatening language
    if any(word in message for word in THREAT_WORDS):
        risk_score += 30
        detected_patterns.append("Threatening language")
        explanations.append(
    "Message contains threats intended to frighten or force the recipient to act."
)

    # Check deceptive message patterns
    if any(word in message for word in DECEPTIVE_PATTERNS):
     risk_score += 25
     detected_patterns.append("Deceptive message pattern")
     explanations.append(
    "Message contains deceptive claims such as fake prizes, rewards or payment requests."
)

    # Check URLs for suspicious structures
    urls = re.findall(r'https?://[^\s]+|www\.[^\s]+', message)

    for url in urls:
        url = url.rstrip(".,!?;:)")

        if url.startswith("www."):
            url = "http://" + url

        parsed_url = urlparse(url)
        hostname = parsed_url.hostname

        suspicious_url = False

        if not hostname:
            suspicious_url = True

        else:
            hostname = hostname.lower()

            # Check HTTP instead of HTTPS
            if parsed_url.scheme != "https":
                suspicious_url = True

            # Check IP address instead of domain
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
                suspicious_url = True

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
            risk_score += 20
            detected_patterns.append("Suspicious URL structure")
            explanations.append(
    "URL contains suspicious characteristics such as an insecure protocol, IP address or unusual domain structure."
)
            break

    # Limit score to 100
    risk_score = min(risk_score, 100)

    # Determine risk level
    if risk_score >= 60:
        risk_level = "High"
    elif risk_score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    # Recommendations
    if risk_score >= 30:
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

    return {
    "risk_score": risk_score,
    "risk_level": risk_level,
    "detected_patterns": detected_patterns,
    "explanations": explanations,
    "recommendations": recommendations
}