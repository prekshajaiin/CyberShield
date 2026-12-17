
import unittest

from modules.permission_advisor import assess_app_permissions


class TestPermissionAdvisor(unittest.TestCase):

    # Test 1: Calculator requesting unusual permissions
    def test_calculator_unusual_permissions(self):
        result = assess_app_permissions(
            "Test Calculator",
            "calculator",
            ["camera", "contacts"]
        )

        self.assertEqual(result["risk_score"], 40)
        self.assertEqual(result["risk_level"], "Moderate")
        self.assertEqual(
            result["unusual_permissions"],
            ["Camera", "Contacts"]
        )

    # Test 2: Navigation app requesting location
    def test_navigation_relevant_permission(self):
        result = assess_app_permissions(
            "Maps App",
            "navigation",
            ["location"]
        )

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["relevant_permissions"], ["Location"])
        self.assertEqual(result["risk_level"], "Low")

    # Test 3: Photo editor with optional camera access
    def test_photo_editor_optional_permission(self):
        result = assess_app_permissions(
            "Photo Editor",
            "photo_editor",
            ["photos", "camera"]
        )

        self.assertEqual(result["relevant_permissions"], ["Photos and Media"])
        self.assertEqual(result["optional_permissions"], ["Camera"])
        self.assertEqual(result["risk_score"], 5)

    # Test 4: Messaging app with unusual SMS access
    def test_messaging_unusual_permission(self):
        result = assess_app_permissions(
            "Chat App",
            "messaging",
            ["contacts", "camera", "sms"]
        )

        self.assertEqual(result["unusual_permissions"], ["SMS"])
        self.assertEqual(result["risk_score"], 20)

    # Test 5: Other category has limited assessment
    def test_other_category(self):
        result = assess_app_permissions(
            "Unknown App",
            "other",
            ["camera"]
        )

        self.assertEqual(result["assessment_status"], "Limited")
        self.assertIsNone(result["risk_score"])
        self.assertEqual(result["risk_level"], "Not assessed")

    # Test 6: Unsupported category
    def test_unsupported_category(self):
        with self.assertRaises(ValueError):
            assess_app_permissions(
                "Test App",
                "banking",
                ["camera"]
            )

    # Test 7: Empty application name
    def test_empty_app_name(self):
        with self.assertRaises(ValueError):
            assess_app_permissions("", "calculator", [])

    # Test 8: Invalid permissions input
    def test_invalid_permissions_input(self):
        with self.assertRaises(ValueError):
            assess_app_permissions(
                "Test App",
                "calculator",
                "camera"
            )

    # Test 9: Duplicate permissions are removed
    def test_duplicate_permissions(self):
        result = assess_app_permissions(
            "Test Calculator",
            "calculator",
            ["camera", "Camera", "camera"]
        )

        self.assertEqual(result["unusual_permissions"], ["Camera"])
        self.assertEqual(result["risk_score"], 20)

    # Test 10: Unrecognized permission is flagged
    def test_unrecognized_permission(self):
        result = assess_app_permissions(
            "Test Calculator",
            "calculator",
            ["unknown_feature"]
        )

        self.assertEqual(
            result["unrecognized_permissions"],
            ["unknown_feature"]
        )
        self.assertEqual(result["risk_score"], 0)

    # Test 11: Output structure
    def test_output_structure(self):
        result = assess_app_permissions(
            "Test App",
            "calculator",
            ["camera"]
        )

        expected_keys = [
            "app_name",
            "app_category",
            "assessment_status",
            "risk_score",
            "risk_level",
            "relevant_permissions",
            "optional_permissions",
            "unusual_permissions",
            "unrecognized_permissions",
            "detected_patterns",
            "explanations",
            "recommendations"
        ]

        for key in expected_keys:
            self.assertIn(key, result)


    # Test 12: Social media category
    def test_social_media_permissions(self):
        result = assess_app_permissions(
            "Social App",
            "social_media",
            ["camera", "location", "sms"]
        )

        self.assertEqual(
            result["relevant_permissions"], ["Camera"]
        )
        self.assertEqual(
            result["optional_permissions"], ["Location"]
        )
        self.assertEqual(
            result["unusual_permissions"], ["SMS"]
        )
        self.assertEqual(result["risk_score"], 25)

    # Test 13: Shopping category
    def test_shopping_permissions(self):
        result = assess_app_permissions(
            "Shopping App",
            "shopping",
            ["location", "contacts"]
        )

        self.assertEqual(
            result["optional_permissions"], ["Location"]
        )
        self.assertEqual(
            result["unusual_permissions"], ["Contacts"]
        )

    # Test 14: Gaming category
    def test_gaming_permissions(self):
        result = assess_app_permissions(
            "Gaming App",
            "gaming",
            ["microphone", "sms"]
        )

        self.assertEqual(
            result["optional_permissions"], ["Microphone"]
        )
        self.assertEqual(
            result["unusual_permissions"], ["SMS"]
        )

    # Test 15: Risk score should never exceed 100
    def test_risk_score_limit(self):
        result = assess_app_permissions(
            "Calculator",
            "calculator",
            [
                "camera", "microphone", "contacts",
                "location", "sms", "accessibility",
                "photos", "storage", "phone", "calendar",
                "nearby_devices", "notifications"
            ]
        )

        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(result["risk_level"], "Very High")



if __name__ == "__main__":
    unittest.main()
