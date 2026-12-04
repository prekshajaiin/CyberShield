"""
digital_arrest.py - Digital Arrest Scam Detection (rule-based, indicative only)

Usage:
    from modules.digital_arrest import analyze_digital_arrest
    result = analyze_digital_arrest("message text")

Returns a dict in the shared CSAP format:
    risk_score, risk_level, detected_patterns, recommendations, disclaimer
"""
import re

MAX_INPUT_CHARS = 5000

# Weights follow section 5.2 of the project plan.
# Each indicator: (label, weight, explanation, [regex patterns])
INDICATORS = [
    (
        "Digital arrest reference",
        25,
        "'Digital arrest' is not a legal procedure in India. No agency arrests people over a call.",
        [r"digital(ly)?\s+arrest", r"virtual\s+arrest", r"online\s+arrest", r"house\s+arrest\s+(on|over)\s+(video|call)"],
    ),
    (
        "Authority impersonation",
        20,
        "The sender claims to be police, CBI, customs, a court, TRAI or a similar authority.",
        [
            r"\bcbi\b", r"\bnarcotics\b", r"\bncb\b", r"\bed\s+officer\b", r"enforcement\s+directorate",
            r"cyber\s*(crime)?\s+(cell|police|branch)", r"\bcustoms\b", r"\btrai\b", r"supreme\s+court",
            r"police\s+(verification|officer|station|department)", r"\bcrime\s+branch\b",
            r"\binspector\b", r"mumbai\s+police", r"delhi\s+police", r"\bi\s+am\s+(an?\s+)?(officer|ips)\b",
        ],
    ),
    (
        "Arrest or legal threat",
        20,
        "Threats of arrest, warrants or cases are used to create fear and panic.",
        [
            r"arrest\s+warrant", r"warrant\s+(has\s+been\s+)?(issued|against)", r"you\s+(will|shall)\s+be\s+arrested",
            r"(will|going\s+to)\s+(be\s+)?arrest", r"money\s+laundering", r"\bfir\b\s+(has\s+been\s+)?(registered|filed)",
            r"case\s+(has\s+been\s+)?(registered|filed)\s+against", r"illegal\s+(parcel|package|items|goods)",
            r"drugs?\s+(found|in\s+(your\s+)?(parcel|package))", r"your\s+(aadhaar|sim|number)\s+(is|was|has\s+been)\s+(used|linked|misused)",
            r"legal\s+action", r"jail",
        ],
    ),
    (
        "Demand for money",
        25,
        "Genuine authorities never ask you to transfer money to 'verify' or 'clear' yourself.",
        [
            r"pay\s+(immediately|now|the\s+fine|a\s+fine|to\s+avoid)", r"transfer\s+(the\s+)?(money|amount|funds)",
            r"(security|verification|refundable)\s+(deposit|amount|fee)", r"\brbi\s+(account|verification)",
            r"safe\s+account", r"fine\s+of\s+(rs|inr|₹)", r"send\s+(money|payment)", r"(upi|neft|rtgs|imps)\b.*\b(transfer|pay|send)",
            r"to\s+avoid\s+arrest",
        ],
    ),
    (
        "Secrecy or continuous video-call compliance",
        10,
        "Scammers isolate victims: staying on video, not telling family, not hanging up.",
        [
            r"do\s+not\s+(tell|inform|share\s+with)\s+(anyone|family|your)", r"don'?t\s+(tell|inform)\s+(anyone|family)",
            r"keep\s+(this|it)\s+(confidential|secret)", r"strictly\s+confidential", r"stay\s+on\s+(the\s+)?(video|call|line)",
            r"do\s+not\s+(disconnect|cut|end)\s+the\s+(call|video)", r"don'?t\s+(disconnect|hang\s*up|cut)",
            r"video\s+call\s+(is\s+)?(mandatory|compulsory)", r"remain\s+(on|under)\s+(camera|surveillance|observation)",
        ],
    ),
]

# Combination bonus: the classic scam chain is authority + threat + money.
# Kept small so the cap of 100 and the plan's weights still dominate.
COMBO_BONUS = 0

RECOMMENDATIONS = [
    "Hang up. There is no such thing as 'digital arrest' under Indian law.",
    "Do not transfer money, share OTPs, Aadhaar, or bank details with the caller.",
    "Do not stay on a video call because someone told you to. You are free to disconnect.",
    "Verify independently: call your local police station or the agency using a number from its official website, not one the caller gave.",
    "Talk to a family member or friend before acting, even if the caller asked you to keep it secret.",
    "If you already paid or shared details, call 1930 immediately and report at cybercrime.gov.in (verify current guidance).",
]

LOW_RECOMMENDATIONS = [
    "No strong scam patterns were found, but this does not guarantee the message is safe.",
    "If anyone asks for money or secrecy over a call or message, stop and verify through official channels.",
]

DISCLAIMER = (
    "This is an indicative, rule-based awareness score, not a confirmed verdict. "
    "A low score does not guarantee safety, and a high score is not proof of fraud."
)


def _risk_level(score):
    if score <= 25:
        return "Low"
    if score <= 50:
        return "Medium"
    if score <= 75:
        return "High"
    return "Critical"


def _normalize(text):
    text = text.lower()
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def analyze_digital_arrest(text):
    """Analyze a message/conversation for digital arrest scam indicators."""
    if text is None or not isinstance(text, str) or not text.strip():
        return {"error": "Please enter a message to analyze."}
    if len(text) > MAX_INPUT_CHARS:
        return {"error": f"Input too long. Please keep it under {MAX_INPUT_CHARS} characters."}

    norm = _normalize(text)
    score = 0
    detected = []

    for label, weight, explanation, patterns in INDICATORS:
        matches = []
        for p in patterns:
            m = re.search(p, norm)
            if m:
                matches.append(m.group(0))
        if matches:
            score += weight
            detected.append({
                "indicator": label,
                "points": weight,
                "explanation": explanation,
                "matched_text": sorted(set(matches))[:5],
            })

    score = min(score, 100)
    level = _risk_level(score)

    return {
        "risk_score": score,
        "risk_level": level,
        "detected_patterns": [d["indicator"] for d in detected],
        "details": detected,
        "recommendations": RECOMMENDATIONS if score > 25 else LOW_RECOMMENDATIONS,
        "disclaimer": DISCLAIMER,
    }


# ---------------------------------------------------------------------------
# Fictional test cases (run: python digital_arrest.py)
# ---------------------------------------------------------------------------
TEST_CASES = [
    ("Normal chat", "Hey, are we meeting for lunch tomorrow at 1?", "Low"),
    (
        "Legit legal info",
        "The court hearing is scheduled for 10 AM next Monday. Please bring your documents to the registry.",
        "Low",
    ),
    (
        "Impersonation only",
        "This is Inspector Sharma from Mumbai Police. We need to talk to you.",
        "Low",  # 20 points: one indicator alone stays Low under the plan's thresholds
    ),
    (
        "Impersonation + threat",
        "CBI officer here. An arrest warrant has been issued against you in a money laundering case.",
        "Medium",  # 40 points: authority (20) + legal threat (20)
    ),
    (
        "Full scam chain",
        "This is CBI. Your Aadhaar was used in a money laundering case. You are under digital arrest. "
        "Stay on video call and do not tell anyone. Transfer the amount to the RBI safe account to avoid arrest.",
        "Critical",
    ),
    (
        "Parcel scam",
        "Customs found drugs in your parcel. Pay the fine immediately or you will be arrested. Keep this confidential.",
        "High",
    ),
    (
        "Threat + money, no authority named",
        "You will be arrested. Pay immediately to avoid arrest.",
        "Medium",  # 20 + 25 = 45
    ),
    ("Empty", "   ", "ERROR"),
]


def _run_tests():
    passed = 0
    for name, msg, expected in TEST_CASES:
        r = analyze_digital_arrest(msg)
        got = "ERROR" if "error" in r else r["risk_level"]
        ok = got == expected
        passed += ok
        score = r.get("risk_score", "-")
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: score={score}, level={got} (expected {expected})")
    print(f"\n{passed}/{len(TEST_CASES)} passed")


if __name__ == "__main__":
    _run_tests()
