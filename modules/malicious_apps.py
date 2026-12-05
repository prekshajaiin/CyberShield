
# CyberShield - Malicious Application Awareness Module

# Risk weights
RISK_WEIGHTS = {
    "sms": 20,
    "accessibility": 25,
    "contacts": 10,
    "unofficial_source": 20,
    "broad_permissions": 15
}


def analyze_app(app_name, permissions,
                installation_source,
                unnecessary_permissions=None,
                broad_permissions=False):

    risk_score = 0
    detected_patterns = []
    explanations = []

    if unnecessary_permissions is None:
        unnecessary_permissions = []

    # Normalize permission names
    permissions = [p.lower().strip() for p in permissions]
    unnecessary_permissions = [
        p.lower().strip() for p in unnecessary_permissions
    ]

    # Check SMS permission
    if "sms" in unnecessary_permissions and "sms" in permissions:
        risk_score += RISK_WEIGHTS["sms"]
        detected_patterns.append("Unnecessary SMS access")
        explanations.append(
            "The application requests SMS access without a clear need. "
            "SMS access may expose sensitive messages and OTPs."
        )

    # Check Accessibility permission
    if ("accessibility" in unnecessary_permissions
            and "accessibility" in permissions):
        risk_score += RISK_WEIGHTS["accessibility"]
        detected_patterns.append("Unnecessary Accessibility access")
        explanations.append(
            "Accessibility access without a clear need may allow "
            "sensitive interactions with device content."
        )

    # Check Contacts permission
    if ("contacts" in unnecessary_permissions
            and "contacts" in permissions):
        risk_score += RISK_WEIGHTS["contacts"]
        detected_patterns.append("Unnecessary Contacts access")
        explanations.append(
            "The application requests Contacts access without "
            "a clear need, which may expose personal information."
        )

    # Check installation source
    if installation_source.lower().strip() == "unofficial":
        risk_score += RISK_WEIGHTS["unofficial_source"]
        detected_patterns.append("Unofficial installation source")
        explanations.append(
            "The application was obtained from an unofficial source. "
            "Its authenticity and integrity may be harder to verify."
        )

    # Check broad permissions
    if broad_permissions:
        risk_score += RISK_WEIGHTS["broad_permissions"]
        detected_patterns.append("Broad permission access")
        explanations.append(
            "The application requests broad or unexplained permissions "
            "that should be reviewed carefully."
        )

    # Limit score to 100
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

    # Recommendations
    recommendations = [
        "Review whether each permission is necessary.",
        "Install applications from trusted official sources.",
        "Avoid granting unnecessary permissions."
    ]

    if "Unofficial installation source" in detected_patterns:
        recommendations.append(
            "Verify the application's authenticity before installing it."
        )

    if not detected_patterns:
        recommendations.append(
            "Continue reviewing app permissions periodically."
        )

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "detected_patterns": detected_patterns,
        "explanations": explanations,
        "recommendations": recommendations
    }
