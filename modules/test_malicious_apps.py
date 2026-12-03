
# CyberShield - Malicious Apps Testing

import unittest
from modules.malicious_apps import analyze_app


class TestMaliciousApps(unittest.TestCase):

    # Test 1: Application with no suspicious indicators
    def test_low_risk(self):
        result = analyze_app(
            "Normal App",
            ["contacts"],
            "official"
        )

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "Low")

    # Test 2: Unnecessary SMS and unofficial source
    def test_medium_risk(self):
        result = analyze_app(
            "Test App",
            ["sms", "contacts"],
            "unofficial",
            ["sms"]
        )

        self.assertEqual(result["risk_score"], 40)
        self.assertEqual(result["risk_level"], "Medium")

    # Test 3: Multiple suspicious permissions
    def test_high_risk(self):
        result = analyze_app(
            "Suspicious App",
            ["sms", "accessibility"],
            "unofficial",
            ["sms", "accessibility"]
        )

        self.assertEqual(result["risk_score"], 65)
        self.assertEqual(result["risk_level"], "High")

    # Test 4: Multiple risk indicators
    def test_critical_risk(self):
        result = analyze_app(
            "Risky App",
            ["sms", "accessibility", "contacts"],
            "unofficial",
            ["sms", "accessibility", "contacts"],
            True
        )

        self.assertEqual(result["risk_score"], 90)
        self.assertEqual(result["risk_level"], "Critical")

    # Test 5: Check output structure
    def test_output_structure(self):
        result = analyze_app(
            "Example App",
            [],
            "official"
        )

        expected_keys = [
            "risk_score",
            "risk_level",
            "detected_patterns",
            "explanations",
            "recommendations"
        ]

        for key in expected_keys:
            self.assertIn(key, result)


if __name__ == "__main__":
    unittest.main()
