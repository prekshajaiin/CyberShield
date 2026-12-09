
import sqlite3
from pathlib import Path

# Database file location
BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "database" / "cybershield.db"


def create_tables():
    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    # Learning resources table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS learning_resources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            topic TEXT NOT NULL,
            content TEXT NOT NULL,
            category TEXT NOT NULL
        )
    """)

    # Quiz questions table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS quiz_questions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            question TEXT NOT NULL,
            option_a TEXT NOT NULL,
            option_b TEXT NOT NULL,
            option_c TEXT NOT NULL,
            option_d TEXT NOT NULL,
            correct_answer TEXT NOT NULL,
            explanation TEXT NOT NULL,
            topic TEXT NOT NULL,
            difficulty TEXT NOT NULL DEFAULT 'Medium'
        )
    """)

    # Check whether difficulty column already exists
    cursor.execute("PRAGMA table_info(quiz_questions)")
    columns = [row[1] for row in cursor.fetchall()]

    # Add difficulty column to an existing database
    if "difficulty" not in columns:
        cursor.execute("""
            ALTER TABLE quiz_questions
            ADD COLUMN difficulty TEXT NOT NULL DEFAULT 'Medium'
        """)

    connection.commit()
    connection.close()

def insert_learning_resource(title, topic, content, category):

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO learning_resources
        (title, topic, content, category)
        SELECT ?, ?, ?, ?
        WHERE NOT EXISTS (
            SELECT 1 FROM learning_resources
            WHERE title = ?
        )
    """, (title, topic, content, category, title))

    connection.commit()
    connection.close()

def insert_quiz_question(question, option_a, option_b,
                         option_c, option_d,
                         correct_answer, explanation, topic,
                         difficulty="Medium"):

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO quiz_questions
        (question, option_a, option_b, option_c, option_d,
         correct_answer, explanation, topic, difficulty)
        SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
        WHERE NOT EXISTS (
            SELECT 1 FROM quiz_questions
            WHERE question = ?
        )
    """, (
        question, option_a, option_b, option_c, option_d,
        correct_answer, explanation, topic, difficulty, question
    ))

    connection.commit()
    connection.close()


def populate_quiz_questions():

    questions = [
        (
            "What is a malicious application?",
            "An application that may perform harmful activities",
            "An application that improves battery life",
            "An application used only for gaming",
            "An application that cleans the screen",
            "A",
            "Malicious applications may perform unwanted activities or misuse access to sensitive information.",
            "Malicious Apps",
            "Medium"
        ),
        (
            "What should you do before granting an app permission?",
            "Grant every permission immediately",
            "Check whether the permission is necessary",
            "Disable all phone security settings",
            "Ignore the permission request",
            "B",
            "Reviewing permissions helps prevent unnecessary access to personal information and device features.",
            "Permissions",
            "Medium"
        ),
        (
            "Why can unnecessary SMS permission be risky?",
            "It increases screen brightness",
            "It improves network speed",
            "It may expose private messages and OTPs",
            "It increases storage space",
            "C",
            "SMS access may expose sensitive messages and one-time passwords.",
            "Permissions",
            "Medium"
        ),
        (
            "Where should applications preferably be installed from?",
            "Unknown websites",
            "Unverified links",
            "Random file-sharing platforms",
            "Trusted official application stores",
            "D",
            "Trusted official sources make it easier to verify application authenticity.",
            "Online Safety",
            "Medium"
        ),
        (
            "Does an unofficial installation source automatically prove that an application is malicious?",
            "Yes, always",
            "No, it only indicates a source that needs additional review",
            "Only for games",
            "Only for social media apps",
            "B",
            "An unofficial source increases the need for caution but does not prove malicious behaviour.",
            "Online Safety",
            "Medium"
        ),
        (
            "What is one possible sign that an application may be unsafe?",
            "It requests permissions unrelated to its purpose",
            "It has a simple interface",
            "It receives regular updates",
            "It uses a small amount of storage",
            "A",
            "Permissions unrelated to an application's purpose may indicate unnecessary access and should be reviewed.",
            "Malicious Apps",
            "Easy"
        ),
        (
            "Why should users avoid assuming that an application is safe just because it is available online?",
            "Every online application is harmful",
            "Some applications may be distributed through untrusted sources",
            "Online applications cannot be updated",
            "All applications require administrator access",
            "B",
            "Some online sources may distribute untrusted applications, so users should verify the source and developer.",
            "Malicious Apps",
            "Challenging"
        ),
        (
            "What should a user do when an application requests access to a feature it does not appear to need?",
            "Grant permission immediately",
            "Ignore the request and continue",
            "Review the permission and deny it if unnecessary",
            "Share the permission with other applications",
            "C",
            "Users should review permission requests and avoid granting access that is not needed.",
            "Permissions",
            "Medium"
        ),
        (
            "What is phishing?",
            "A method of protecting files",
            "A fraudulent attempt to obtain sensitive information",
            "A way to improve internet speed",
            "A method of updating software",
            "B",
            "Phishing uses deceptive messages or websites to trick people into revealing sensitive information.",
            "Phishing",
            "Easy"
        ),
        (
            "You receive an unexpected email asking you to verify your account through a link. What should you do?",
            "Click the link immediately",
            "Reply with your password",
            "Verify the message through the official website or app",
            "Forward it to everyone",
            "C",
            "Verify unexpected account messages independently using the organisation's official website or app.",
            "Phishing",
            "Medium"
        ),
        (
            "Why can a phishing message be difficult to identify?",
            "It may imitate the appearance and language of a trusted organization",
            "It always contains spelling mistakes",
            "It can only arrive through email",
            "It never includes links",
            "A",
            "Phishing messages can imitate trusted organisations, making independent verification important.",
            "Phishing",
            "Challenging"
        ),
        (
            "What is a common warning sign of a digital arrest scam?",
            "An official-looking caller demanding money to avoid legal action",
            "A routine software update",
            "A reminder to renew a subscription",
            "A notification about a completed download",
            "A",
            "Demands for money under threats of immediate legal action are a major warning sign of a scam.",
            "Digital Arrest Scams",
            "Easy"
        ),
        (
            "What should you do if someone claiming to be an official threatens you over a video call and demands money?",
            "Follow their instructions",
            "Share your banking details",
            "End the interaction and independently verify the claim through official channels",
            "Transfer a small amount first",
            "C",
            "End the suspicious interaction and verify any claim independently through official channels.",
            "Digital Arrest Scams",
            "Medium"
        ),
        (
            "Why should a person never share an OTP with someone claiming to be a government or law-enforcement official?",
            "OTPs are public information",
            "OTPs can help authorize access or transactions",
            "OTPs are only used for entertainment",
            "OTPs cannot be misused",
            "B",
            "OTPs are confidential and can be used to authorize access or transactions.",
            "Digital Arrest Scams",
            "Challenging"
        ),
        (
            "Which practice helps protect personal information online?",
            "Reusing the same password everywhere",
            "Sharing OTPs with trusted callers",
            "Using strong, unique passwords and enabling two-factor authentication",
            "Clicking every promotional link",
            "C",
            "Strong unique passwords and two-factor authentication help protect online accounts.",
            "Online Safety",
            "Medium"
        )
    ]

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    # Rename the previous quiz topic
    cursor.execute("""
        UPDATE quiz_questions
        SET topic = 'Online Safety'
        WHERE topic = 'Installation Safety'
    """)

    connection.commit()
    connection.close()

    for question in questions:
        insert_quiz_question(*question)

    print("Quiz questions inserted successfully!")

def populate_learning_resources():

    resources = [
        (
            "Understanding Malicious Applications",
            "Malicious Apps",
            "Malicious applications are apps designed to perform unwanted or harmful activities. They may misuse personal information, access sensitive data, or affect device security.",
            "Awareness"
        ),
        (
            "Understanding App Permissions",
            "Permissions",
            "App permissions allow applications to access device features such as contacts, SMS, camera, microphone, and location. Users should grant only permissions that are necessary for the app's functionality.",
            "Awareness"
        ),
        (
            "Risks of SMS and Accessibility Permissions",
            "Permissions",
            "Unnecessary SMS access may expose sensitive messages, while misuse of accessibility access may allow an app to interact with device content. Always review why an app requests these permissions.",
            "Awareness"
        ),
        (
            "Safe Application Installation Practices",
            "Online Safety",
            "Install applications from trusted sources, review app details and permissions, and avoid suspicious links or unknown installation files.",
            "Safety Tips"
        ),
        (
            "Protecting Personal Information",
            "Online Safety",
            "Protect personal information by using strong passwords, enabling two-factor authentication, avoiding suspicious links, and sharing sensitive information carefully.",
            "Safety Tips"
        )
    ]

    for resource in resources:
        insert_learning_resource(*resource)

    print("Learning resources inserted successfully!")

def get_learning_resources(topic=None):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    if topic:
        cursor.execute("""
            SELECT * FROM learning_resources
            WHERE topic = ?
            ORDER BY id
        """, (topic,))
    else:
        cursor.execute("""
            SELECT * FROM learning_resources
            ORDER BY id
        """)

    resources = [dict(row) for row in cursor.fetchall()]

    connection.close()
    return resources

def get_quiz_questions(topic=None, difficulty=None):

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    query = "SELECT * FROM quiz_questions"
    conditions = []
    values = []

    if topic:
        conditions.append("topic = ?")
        values.append(topic)

    if difficulty:
        conditions.append("difficulty = ?")
        values.append(difficulty)

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += " ORDER BY id"

    cursor.execute(query, values)

    questions = [dict(row) for row in cursor.fetchall()]

    connection.close()
    return questions

if __name__ == "__main__":
    create_tables()
    print("CyberShield database and tables created successfully!")

    populate_learning_resources()
    populate_quiz_questions()

    print("\nStored Learning Resources:")
    for resource in get_learning_resources():
        print(resource["title"])

    print("\nStored Quiz Questions:")
    for question in get_quiz_questions():
        print(question["question"])
