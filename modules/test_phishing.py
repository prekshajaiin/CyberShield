from phishing import analyze_phishing

test_cases = [
    {
        "name": "Normal message",
        "message": "Hello, your class starts at 10 AM."
    },
    {
        "name": "Suspicious OTP request",
        "message": "Share your OTP and password immediately."
    },
    {
        "name": "Threatening message",
        "message": "Your account is suspended. Legal action will be taken."
    },
    {
        "name": "Fake prize message",
        "message": "You have won a prize. Click the link to claim your reward."
    },
    {
        "name": "Suspicious HTTP URL",
        "message": "Visit http://example.com to claim your offer."
    },
    {
        "name": "IP address URL",
        "message": "Visit https://192.168.1.1/login"
    },
    {
        "name": "Normal HTTPS URL",
        "message": "Visit https://example.com for information."
    }
]

for test in test_cases:
    print("\nTest:", test["name"])
    result = analyze_phishing(test["message"])
    print(result)