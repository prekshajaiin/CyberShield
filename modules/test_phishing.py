# CyberShield - Phishing Detection Test Cases
# Member 2: Phishing Detection

from phishing import analyze_phishing


# Fictional test cases
test_cases = [

    {
        "name": "Normal message",
        "message": "Hello, your class starts at 10 AM.",
        "expected_score": 0,
        "expected_level": "Low"
    },

    {
        "name": "Suspicious OTP request",
        "message": "Share your OTP and password immediately.",
        "expected_score": 85,
        "expected_level": "Critical"
    },

    {
        "name": "Threatening message",
        "message": "Your account is suspended. Legal action will be taken.",
        "expected_score": 40,
        "expected_level": "Medium"
    },

    {
        "name": "Fake prize message",
        "message": "You have won a prize. Click the link to claim your reward.",
        "expected_score": 35,
        "expected_level": "Medium"
    },

    {
        "name": "Suspicious HTTP URL",
        "message": "Visit http://example.com to claim your offer.",
        "expected_score": 30,
        "expected_level": "Medium"
    },

    {
        "name": "IP address URL",
        "message": "Visit https://192.168.1.1/login",
        "expected_score": 40,
        "expected_level": "Medium"
    },

    {
        "name": "Normal HTTPS URL",
        "message": "Visit https://example.com for information.",
        "expected_score": 0,
        "expected_level": "Low"
    }
]


# Run existing test cases
passed = 0
failed = 0

for test in test_cases:

    print("\nTest:", test["name"])

    result = analyze_phishing(test["message"])

    print("Result:", result)

    if (
        result["risk_score"] == test["expected_score"]
        and result["risk_level"] == test["expected_level"]
        and "explanations" in result
        and "recommendations" in result
        and "detected_patterns" in result
    ):

        print("PASS: Test result is correct")
        passed += 1

    else:

        print("FAIL: Test result is incorrect")
        failed += 1


# Test 8: Exactly 5000 characters
print("\nTest: Maximum allowed length (5000 characters)")

try:
    result = analyze_phishing("A" * 5000)

    if result["risk_level"] == "Low":
        print("PASS: 5000 characters accepted")
        passed += 1
    else:
        print("FAIL: Unexpected result")
        failed += 1

except Exception as e:
    print("FAIL:", e)
    failed += 1


# Test 9: Exceeding 5000 characters
print("\nTest: Exceeding maximum length (5001 characters)")

try:
    analyze_phishing("A" * 5001)

    print("FAIL: Oversized message was accepted")
    failed += 1

except ValueError as e:

    if "5000 characters" in str(e):
        print("PASS: Oversized message rejected")
        passed += 1
    else:
        print("FAIL:", e)
        failed += 1


# Display test summary
total_tests = len(test_cases) + 2

print("\n---------- TEST SUMMARY ----------")
print("Total tests:", total_tests)
print("Passed:", passed)
print("Failed:", failed)

assert failed == 0, "Some test cases failed!"

print("All tests passed successfully!")