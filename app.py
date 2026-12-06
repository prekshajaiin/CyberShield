

from flask import Flask, render_template, request
from modules.phishing import analyze_phishing
from modules.digital_arrest import analyze_digital_arrest
from modules.malicious_apps import analyze_app
from modules.database import get_quiz_questions

app = Flask(__name__)

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")

@app.route("/phishing")
def phishing():
    return render_template("phishing.html")


# Phishing analysis route
@app.route("/analyze-phishing", methods=["POST"])
def analyze_phishing_route():

    message = request.form.get("message", "").strip()
    url = request.form.get("url", "").strip()

    if not message:
        return "Please enter a message to analyse.", 400

    # Include the optional URL in the analysis
    if url:
        message += "\n" + url

    # Call the phishing detection module
    result = analyze_phishing(message)

    # Display the analysis result
    return render_template(
        "result.html",
        module_name="Phishing Detection",
        result=result
    )


@app.route("/digital-arrest")
def digital_arrest():
    return render_template("digital_arrest.html")

# Digital arrest analysis route
@app.route("/analyze-digital-arrest", methods=["POST"])
def analyze_digital_arrest_route():

    message = request.form.get("message", "").strip()

    if not message:
        return "Please enter a message to analyse.", 400

    result = analyze_digital_arrest(message)

    if "error" in result:
        return result["error"], 400

    # Adapt the digital arrest output for the common result page
    result["explanations"] = [
        detail["explanation"]
        for detail in result.get("details", [])
    ]

    return render_template(
        "result.html",
        module_name="Digital Arrest Scam Detection",
        result=result
    )

@app.route("/malicious-apps")
def malicious_apps():
    return render_template("malicious_apps.html")

# Malicious app analysis route
@app.route("/analyze-app", methods=["POST"])
def analyze_app_route():

    app_name = request.form.get("app_name", "").strip()
    source = request.form.get("source", "unknown")
    permissions = request.form.getlist("permissions")
    unnecessary_permissions = request.form.getlist("unnecessary_permissions")

    if not app_name:
        return "Please enter the application name.", 400

    # Convert the form's source values to the module's expected values
    if source in ["official_store", "official_website"]:
        installation_source = "official"
    elif source == "third_party":
        installation_source = "unofficial"
    else:
        installation_source = "unknown"

    # Unnecessary permissions will be added to the form in the next step
    result = analyze_app(
    app_name,
    permissions,
    installation_source,
    unnecessary_permissions=unnecessary_permissions,
    broad_permissions=False
)
    

    return render_template(
        "result.html",
        module_name="Malicious Application Awareness",
        result=result
    )

@app.route("/awareness")
def awareness():
    return render_template("awareness.html")

@app.route("/learning")
def learning():
    return render_template("learning.html")

@app.route("/quiz")
def quiz():
    questions = get_quiz_questions()

    safe_questions = []

    for q in questions:
        safe_questions.append({
            "id": q["id"],
            "question": q["question"],
            "options": [
                q["option_a"],
                q["option_b"],
                q["option_c"],
                q["option_d"]
            ]
        })

    return render_template("quiz.html", questions=safe_questions)


@app.route("/submit-quiz", methods=["POST"])
def submit_quiz():

    questions = get_quiz_questions()

    score = 0
    total = len(questions)
    feedback = []

    for q in questions:
        selected_answer = request.form.get(f"q{q['id']}")
        correct_answer = q["correct_answer"]

        is_correct = selected_answer == correct_answer

        if is_correct:
            score += 1

        feedback.append({
            "question": q["question"],
            "selected_answer": selected_answer,
            "correct_answer": correct_answer,
            "is_correct": is_correct,
            "explanation": q["explanation"]
        })

    safe_questions = []

    for q in questions:
        safe_questions.append({
            "id": q["id"],
            "question": q["question"],
            "options": [
                q["option_a"],
                q["option_b"],
                q["option_c"],
                q["option_d"]
            ]
        })

    return render_template(
        "quiz.html",
        questions=safe_questions,
        score=score,
        total=total,
        feedback=feedback
    )



if __name__ == "__main__":
    app.run(debug=True)


