
"""
CyberShield - Application Permission and Privacy Risk Advisor

Provides a rule-based assessment of application permissions
based on the selected application category.

This is an awareness tool, not a malware detector.
"""

# Permissions commonly relevant to each application category.
# These rules are indicative, not absolute requirements.

CATEGORY_RULES = {
    "calculator": {
        "relevant": [],
        "optional": []
    },
    "photo_editor": {
        "relevant": ["photos", "storage"],
        "optional": ["camera", "microphone"]
    },
    "social_media": {
        "relevant": ["camera", "microphone", "photos"],
        "optional": ["location", "contacts", "storage"]
    },
    "messaging": {
        "relevant": ["contacts", "camera", "microphone"],
        "optional": ["photos", "storage", "location"]
    },
    "navigation": {
        "relevant": ["location"],
        "optional": ["microphone", "camera"]
    },
    "shopping": {
        "relevant": [],
        "optional": ["location", "camera", "photos"]
    },
    "gaming": {
        "relevant": [],
        "optional": ["microphone", "photos", "storage"]
    },
    "other": None
}


# Standard permission names and their display labels.

PERMISSION_LABELS = {
    "camera": "Camera",
    "microphone": "Microphone",
    "contacts": "Contacts",
    "location": "Location",
    "sms": "SMS",
    "accessibility": "Accessibility",
    "photos": "Photos and Media",
    "storage": "Storage",
    "phone": "Phone",
    "calendar": "Calendar",
    "nearby_devices": "Nearby Devices",
    "notifications": "Notifications"
}


# Risk points assigned to permission classifications.

RISK_WEIGHTS = {
    "unusual": 20,
    "optional": 5
}


def normalize_permission(permission):
    """Normalize permission names for consistent comparison."""

    return permission.lower().strip().replace(" ", "_").replace("-", "_")


def get_risk_level(score):
    """Determine the indicative privacy risk level."""

    if score >= 61:
        return "Very High"
    elif score >= 41:
        return "High"
    elif score >= 21:
        return "Moderate"
    else:
        return "Low"


def assess_app_permissions(app_name, app_category, permissions):
    """
    Assess requested permissions based on application category.

    Parameters:
        app_name: Name of the application.
        app_category: Supported application category.
        permissions: List of requested permissions.

    Returns:
        Dictionary containing the privacy assessment.
    """

    if not isinstance(app_name, str) or not app_name.strip():
        raise ValueError("Application name cannot be empty.")

    if not isinstance(app_category, str) or not app_category.strip():
        raise ValueError("Application category cannot be empty.")

    if isinstance(permissions, str):
        raise ValueError("Permissions must be provided as a list.")

    if permissions is None:
        raise ValueError("Permissions cannot be None.")

    category = app_category.lower().strip().replace(" ", "_")

    if category not in CATEGORY_RULES:
        raise ValueError("Unsupported application category.")

    normalized_permissions = []

    for permission in permissions:
        if not isinstance(permission, str) or not permission.strip():
            raise ValueError("Each permission must be a non-empty string.")

        normalized = normalize_permission(permission)

        if normalized not in normalized_permissions:
            normalized_permissions.append(normalized)

    # The 'other' category has no reliable comparison rules.
    if CATEGORY_RULES[category] is None:
        return {
            "app_name": app_name.strip(),
            "app_category": category,
            "assessment_status": "Limited",
            "risk_score": None,
            "risk_level": "Not assessed",
            "relevant_permissions": [],
            "optional_permissions": [],
            "unusual_permissions": [],
            "unrecognized_permissions": [],
            "detected_patterns": [],
            "explanations": [
                "No category-specific permission rules are available. "
                "Permission relevance cannot be reliably assessed."
            ],
            "recommendations": [
                "Review the application's privacy policy.",
                "Check why each permission is requested.",
                "Avoid granting access that is not needed."
            ]
        }

    rules = CATEGORY_RULES[category]

    relevant = []
    optional = []
    unusual = []
    unrecognized = []

    # Compare each requested permission with category rules.
    for permission in normalized_permissions:

        if permission not in PERMISSION_LABELS:
            unrecognized.append(permission)

        elif permission in rules["relevant"]:
            relevant.append(permission)

        elif permission in rules["optional"]:
            optional.append(permission)

        else:
            unusual.append(permission)

    # Calculate indicative privacy risk.
    risk_score = (
        len(unusual) * RISK_WEIGHTS["unusual"]
        + len(optional) * RISK_WEIGHTS["optional"]
    )

    risk_score = min(risk_score, 100)

    explanations = []

    for permission in relevant:
        label = PERMISSION_LABELS[permission]

        explanations.append(
            f"{label} access is commonly associated with "
            f"the selected application category."
        )

    for permission in optional:
        label = PERMISSION_LABELS[permission]

        explanations.append(
            f"{label} access may support additional features, "
            f"but its necessity should be reviewed."
        )

    for permission in unusual:
        label = PERMISSION_LABELS[permission]

        explanations.append(
            f"{label} access does not appear commonly necessary "
            f"for this application category. Check why it is requested."
        )

    for permission in unrecognized:
        explanations.append(
            f"The permission '{permission}' is not in the "
            "supported permission list and needs manual review."
        )

    recommendations = [
        "Grant only permissions needed for the features you use.",
        "Review the application's privacy policy.",
        "Recheck permissions after application updates."
    ]

    if unusual:
        recommendations.append(
            "Review unusual permissions and consider denying access "
            "if the application does not need them."
        )

    if optional:
        recommendations.append(
            "Check whether optional permissions are required "
            "for the application's additional features."
        )

    if unrecognized:
        recommendations.append(
            "Verify the purpose of unrecognized permissions "
            "before granting access."
        )

    if not normalized_permissions:
        recommendations.append(
            "No permissions were selected for this assessment."
        )

    detected_patterns = [
        f"Potentially unusual permission: {PERMISSION_LABELS[p]}"
        for p in unusual
    ]

    return {
        "app_name": app_name.strip(),
        "app_category": category,
        "assessment_status": "Completed",
        "risk_score": risk_score,
        "risk_level": get_risk_level(risk_score),
        "relevant_permissions": [
            PERMISSION_LABELS[p] for p in relevant
        ],
        "optional_permissions": [
            PERMISSION_LABELS[p] for p in optional
        ],
        "unusual_permissions": [
            PERMISSION_LABELS[p] for p in unusual
        ],
        "unrecognized_permissions": unrecognized,
        "detected_patterns": detected_patterns,
        "explanations": explanations,
        "recommendations": recommendations
    }
