import unittest

from backend.analyzer import analyze_password


class TestPasswordAnalyzer(unittest.TestCase):

    # Test 1: Weak password
    def test_weak_password(self):
        result = analyze_password("abc")

        self.assertEqual(result["strength"], "WEAK")
        self.assertEqual(result["score"], 15)

    # Test 2: Strong password
    def test_strong_password(self):
        result = analyze_password("SecurePass123!")

        self.assertEqual(result["strength"], "STRONG")
        self.assertEqual(result["score"], 85)

    # Test 3: Common password detection
    def test_common_password(self):
        result = analyze_password("password123")

        self.assertIn("Avoid commonly used passwords.", result["recommendations"])

    # Test 4: Repeated character detection
    def test_repeated_characters(self):
        result = analyze_password("aaaa1234")

        self.assertIn(
            "Avoid repeating the same character multiple times.",
            result["recommendations"],
        )

    # Test 5: Predictable sequence detection
    def test_predictable_pattern(self):
        result = analyze_password("abc123456")

        self.assertIn(
            "Avoid predictable sequences and patterns.", result["recommendations"]
        )


if __name__ == "__main__":
    unittest.main()
