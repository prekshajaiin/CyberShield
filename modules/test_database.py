
import unittest
import sqlite3
import tempfile
from pathlib import Path

from modules import database


class TestCyberShieldDatabase(unittest.TestCase):

    def setUp(self):
        # Create a temporary database for each test
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db_path = database.DB_PATH

        database.DB_PATH = (
            Path(self.temp_dir.name) / "test_cybershield.db"
        )

        database.create_tables()

    def tearDown(self):
        # Restore the original database path
        database.DB_PATH = self.original_db_path
        self.temp_dir.cleanup()

    def test_tables_created(self):
        connection = sqlite3.connect(database.DB_PATH)
        cursor = connection.cursor()

        cursor.execute("""
            SELECT name FROM sqlite_master
            WHERE type = 'table'
        """)

        tables = [row[0] for row in cursor.fetchall()]

        connection.close()

        self.assertIn("learning_resources", tables)
        self.assertIn("quiz_questions", tables)

    def test_learning_resource(self):
        database.insert_learning_resource(
            "Test Resource",
            "Testing",
            "This is a test learning resource.",
            "Awareness"
        )

        resources = database.get_learning_resources("Testing")

        self.assertEqual(len(resources), 1)
        self.assertEqual(resources[0]["title"], "Test Resource")
        self.assertEqual(resources[0]["category"], "Awareness")

    def test_quiz_question(self):
        database.insert_quiz_question(
            "What is a test question?",
            "Option A",
            "Option B",
            "Option C",
            "Option D",
            "B",
            "This is a test explanation.",
            "Testing"
        )

        questions = database.get_quiz_questions("Testing")

        self.assertEqual(len(questions), 1)
        self.assertEqual(
            questions[0]["question"],
            "What is a test question?"
        )
        self.assertEqual(questions[0]["correct_answer"], "B")

    def test_duplicate_learning_resource(self):
        resource = (
            "Duplicate Test",
            "Testing",
            "Test content",
            "Awareness"
        )

        database.insert_learning_resource(*resource)
        database.insert_learning_resource(*resource)

        resources = database.get_learning_resources("Testing")

        self.assertEqual(len(resources), 1)

    def test_duplicate_quiz_question(self):
        question = (
            "Duplicate question?",
            "Option A",
            "Option B",
            "Option C",
            "Option D",
            "A",
            "Test explanation",
            "Testing"
        )

        database.insert_quiz_question(*question)
        database.insert_quiz_question(*question)

        questions = database.get_quiz_questions("Testing")

        self.assertEqual(len(questions), 1)


if __name__ == "__main__":
    unittest.main()
