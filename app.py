

from flask import Flask, render_template, request
from modules.phishing import analyze_phishing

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

@app.route("/malicious-apps")
def malicious_apps():
    return render_template("malicious_apps.html")

@app.route("/awareness")
def awareness():
    return render_template("awareness.html")

@app.route("/learning")
def learning():
    return render_template("learning.html")

@app.route("/quiz")
def quiz():
    return render_template("quiz.html")


if __name__ == "__main__":
    app.run(debug=True)


