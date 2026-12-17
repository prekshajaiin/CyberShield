# Application Permission and Privacy Risk Advisor

## Overview
The Permission Advisor is a rule-based backend module of CyberShield. It assesses application permissions according to the selected application category and provides an indicative privacy risk score.

This module is intended for cybersecurity awareness. It does not scan APK files, detect malware, or guarantee that an application is safe or unsafe.

## Supported Application Categories
- Calculator
- Photo Editor
- Social Media
- Messaging
- Navigation
- Shopping
- Gaming
- Other

## Main Function

```python
from modules.permission_advisor import assess_app_permissions

result = assess_app_permissions(
    "Test Calculator",
    "calculator",
    ["camera", "contacts"]
)
```

### Parameters
- `app_name`: Name of the application.
- `app_category`: Selected application category.
- `permissions`: List of permissions requested by the application.

### Output
The function returns a dictionary containing:
- Application name and category
- Assessment status
- Indicative risk score and risk level
- Relevant, optional, unusual and unrecognized permissions
- Detected patterns
- Explanations
- Recommendations

## Risk Scoring
- Unusual permission: 20 points
- Optional permission: 5 points
- Relevant permission: 0 points
- Unrecognized permission: flagged for manual review, not scored

Risk levels:
- 0–20: Low
- 21–40: Moderate
- 41–60: High
- 61–100: Very High

These values are prototype heuristics, not scientifically calibrated measurements.

## Testing

Run the tests using:

```bash
python3 -m unittest modules.test_permission_advisor -v
```

The module includes tests for category assessment, permission classification, duplicate inputs, invalid inputs, unrecognized permissions and risk-score limits.

## Important Note
Permission relevance depends on the application's actual features. A permission classified as unusual does not prove malicious behaviour. Users should review the application's purpose, privacy policy and permission requests before making decisions.
