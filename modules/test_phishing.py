from phishing import analyze_phishing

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

passed = 0
failed = 0

for test in test_cases:
    print("\nTest:", test["name"])

    result = analyze_phishing(test["message"])

    print(result)

    if (result["risk_score"] == test["expected_score"]
            and result["risk_level"] == test["expected_level"]):

        print("PASS: Test result is correct")
        passed += 1

    else:
        print("FAIL: Expected score:",
              test["expected_score"],
              "Expected level:",
              test["expected_level"])
        failed += 1

print("\n---------- TEST SUMMARY ----------")
print("Total tests:", len(test_cases))
print("Passed:", passed)
print("Failed:", failed)

assert failed == 0, "Some test cases failed!"

print("All tests passed successfully!")