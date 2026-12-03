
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
            topic TEXT NOT NULL
        )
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



def populate_learning_resources():

    resources = [
        (
            "Understanding Malicious Applications",
            "Malicious Apps",
            "Malicious applications are software programs that may "
            "perform unwanted or harmful activities. Some applications "
            "may misuse permissions to access sensitive information. "
            "Users should review app behaviour and permissions carefully.",
            "Awareness"
        ),
        (
            "Understanding App Permissions",
            "Permissions",
            "App permissions determine what device features and data "
            "an application can access. Examples include contacts, "
            "SMS, camera, microphone and location.",
            "Awareness"
        ),
        (
            "Risks of SMS and Accessibility Permissions",
            "Permissions",
            "SMS access may expose private messages and OTPs. "
            "Accessibility access can allow sensitive interactions "
            "with device content. Grant these permissions only when "
            "they are genuinely needed.",
            "Safety"
        ),
        (
            "Safe Application Installation Practices",
            "Installation Safety",
            "Prefer trusted official application stores. Check the "
            "developer, reviews and requested permissions before "
            "installing an application. An unofficial source does "
            "not automatically mean an application is malicious.",
            "Safety"
        ),
        (
            "Protecting Personal Information",
            "Privacy",
            "Avoid granting unnecessary permissions. Review app "
            "permissions periodically and keep applications updated. "
            "Be cautious when sharing personal information.",
            "Privacy"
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


def insert_quiz_question(question, option_a, option_b,
                         option_c, option_d,
                         correct_answer, explanation, topic):

    connection = sqlite3.connect(DB_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO quiz_questions
        (question, option_a, option_b, option_c, option_d,
         correct_answer, explanation, topic)
        SELECT ?, ?, ?, ?, ?, ?, ?, ?
        WHERE NOT EXISTS (
            SELECT 1 FROM quiz_questions
            WHERE question = ?
        )
    """, (
        question, option_a, option_b, option_c, option_d,
        correct_answer, explanation, topic, question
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
            "Malicious applications may perform unwanted activities "
            "or misuse access to sensitive information.",
            "Malicious Apps"
        ),
        (
            "What should you do before granting an app permission?",
            "Grant every permission immediately",
            "Check whether the permission is necessary",
            "Disable all phone security settings",
            "Ignore the permission request",
            "B",
            "Reviewing permissions helps prevent unnecessary access "
            "to personal information and device features.",
            "Permissions"
        ),
        (
            "Why can unnecessary SMS permission be risky?",
            "It increases screen brightness",
            "It improves network speed",
            "It may expose private messages and OTPs",
            "It increases storage space",
            "C",
            "SMS access may expose sensitive messages and "
            "one-time passwords.",
            "Permissions"
        ),
        (
            "Where should applications preferably be installed from?",
            "Unknown websites",
            "Unverified links",
            "Random file-sharing platforms",
            "Trusted official application stores",
            "D",
            "Trusted official sources make it easier to verify "
            "application authenticity.",
            "Installation Safety"
        ),
        (
            "Does an unofficial installation source automatically "
            "prove that an application is malicious?",
            "Yes, always",
            "No, it only indicates a source that needs additional review",
            "Only for games",
            "Only for social media apps",
            "B",
            "An unofficial source increases the need for caution "
            "but does not prove malicious behaviour.",
            "Installation Safety"
        )
    ]

    for question in questions:
        insert_quiz_question(*question)

    print("Quiz questions inserted successfully!")


def get_quiz_questions(topic=None):
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    if topic:
        cursor.execute("""
            SELECT * FROM quiz_questions
            WHERE topic = ?
            ORDER BY id
        """, (topic,))
    else:
        cursor.execute("""
            SELECT * FROM quiz_questions
            ORDER BY id
        """)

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