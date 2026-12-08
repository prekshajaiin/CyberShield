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

# Reusable pieces for money-demand patterns
AMT = r"(?:₹|rs\.?|inr|rupees)\s?\d[\d,]*(?:\.\d+)?(?:\s?(?:k|lakhs?|crores?))?"
URG = r"(?:urgent(?:ly)?|immediately|right\s+now|at\s+once|asap|today|within\s+\d+\s*(?:minutes?|mins?|hours?))"
VERB = r"(?:transfer|send|pay|deposit|remit)"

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
            r"(face|facing|lead\s+to|result\s+in)\s+(serious\s+|severe\s+|strict\s+)?(legal\s+|criminal\s+)?(consequences|action|charges|penalt\w+)",
            r"(serious|severe|strict)\s+(legal\s+)?(consequences|action)",
            r"(your\s+)?(life|career|future|reputation|family)\s+(will\s+be|is\s+going\s+to\s+be)\s+(ruined|destroyed|finished)",
            r"you\s+(will|shall)\s+(go\s+to|be\s+sent\s+to)\s+(jail|prison)",
            r"(we\s+will|they\s+will)\s+(seize|freeze|block)\s+(your\s+)?(account|assets|sim|passport)",
            r"your\s+(account|sim|number|aadhaar|passport)\s+(will\s+be|has\s+been)\s+(blocked|frozen|seized|suspended|cancelled)",
            # Investigation claims aimed at the reader (not general news or legal info)
            r"you\s+(are|were|have\s+been)\s+(currently\s+)?(under|being)\s+(an?\s+)?(investigat\w+|surveillance)",
            r"you\s+are\s+(a\s+)?(suspect|accused)",
            r"your\s+(name|case|number|aadhaar|account|parcel|identity)\b.{0,40}\b(under\s+investigation|being\s+investigated)",
            r"(serious|urgent|grave|sensitive)\s+(legal|criminal)\s+(matter|case|issue|offen[cs]e)",
            r"(involved|implicated|named)\s+in\s+(an?\s+)?(criminal|illegal|fraud|serious)\b",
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
            # Urgent demand for a specific amount, in either order, with or without any authority
            r"%s\b.{0,60}\b%s\b.{0,40}%s" % (URG, VERB, AMT),
            r"\b%s\b.{0,40}%s.{0,60}\b%s" % (VERB, AMT, URG),
            r"\b(transfer|send|deposit)\b.{0,30}%s.{0,40}\b(to|into)\b.{0,25}\b(account|upi|wallet|number)\b" % AMT,
        ],
    ),
    (
        "Secrecy, urgency or pressure to comply",
        10,
        "Scammers rush and isolate victims: cooperate now, stay on video, tell no one.",
        [
            r"(cooperate|comply|respond|report|appear)\s+(with\s+us\s+)?(immediately|right\s+now|at\s+once|urgently)",
            r"(immediate|urgent)\s+(cooperation|compliance|response|action)\s+(is\s+)?(required|needed|mandatory)",
            r"(failure|refusal)\s+to\s+(cooperate|comply|respond)",
            r"(if\s+you\s+)?(do\s+not|don'?t|fail\s+to)\s+(cooperate|comply)",
            r"within\s+(the\s+next\s+)?\d+\s*(minutes?|hours?|mins?)",
            r"%s\b.{0,60}\b%s\b.{0,40}%s" % (URG, VERB, AMT),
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
            points = weight
            # Several distinct threat phrases = stronger intimidation
            if label == "Arrest or legal threat" and len(set(matches)) >= 2:
                points += 10
            score += points
            detected.append({
                "indicator": label,
                "points": points,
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
        "Critical",  # authority + several threats + money + secrecy
    ),
    (
        "Threat + money, no authority named",
        "You will be arrested. Pay immediately to avoid arrest.",
        "High",  # threat (20 + 10 for repeated threats) + money (25)
    ),
    (
        "Investigation claim + immediate pressure (no money)",
        "You are under investigation in a serious legal matter. You must cooperate immediately.",
        "Medium",  # 20 + 10 = 30
    ),
    (
        "Under investigation + failure to cooperate",
        "Your account is under investigation. Failure to cooperate will lead to action.",
        "Medium",
    ),
    (
        "Legit: news about an investigation",
        "Police are investigating the bank fraud case and the matter is under investigation, officials said.",
        "Low",
    ),
    (
        "Legit: lawyer appointment reminder",
        "Reminder: your meeting with the lawyer about the property legal matter is at 4 PM tomorrow.",
        "Low",
    ),
    (
        "Legit: employer audit request",
        "Please cooperate with the audit team when they visit next week. Share the files by Friday.",
        "Low",
    ),
    (
        "Legit: court summons info",
        "Your court hearing is scheduled for 10 AM on 15 Dec. Please bring your ID and case documents.",
        "Low",
    ),
    (
        "DA-3: threatening legal language, no money",
        "You will face serious legal consequences. Your account will be blocked and your life will be ruined if you do not respond.",
        "Medium",
    ),
    (
        "DA-4: urgent transfer demand, no authority",
        "Urgent! Transfer Rs 25,000 to this account immediately.",
        "Medium",
    ),
    (
        "DA-4 variant: rupee symbol",
        "Send ₹25,000 right now or there will be trouble.",
        "Low",  # amount demand alone: 25 points, flagged but Low
    ),
    (
        "Legit: friend asks for lunch money",
        "Can you send ₹200 for lunch? I'll pay you back tomorrow.",
        "Low",
    ),
    (
        "Legit: bill reminder",
        "Please pay ₹500 for the electricity bill by Friday.",
        "Low",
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
