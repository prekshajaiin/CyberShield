from flask import Flask

app = Flask(__name__)


@app.route("/")
def home():
    return "<h1>Welcome to CyberShield!</h1><p>Your Cyber Security Awareness Platform</p>"


if __name__ == "__main__":
    app.run(debug=True)