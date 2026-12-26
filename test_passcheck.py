import hashlib
import io
import unittest

import passcheck


class AnalyseTests(unittest.TestCase):
    def reasons(self, password):
        return {p[2] for p in passcheck.find_patterns(password)}

    def test_common_word_in_leet_is_found(self):
        self.assertIn("common word", self.reasons("P@ssw0rd"))
        self.assertEqual(passcheck.analyse("P@ssw0rd")["level"], "Very weak")

    def test_patterns(self):
        self.assertIn("sequence", self.reasons("xkabcdz"))
        self.assertIn("repeated character", self.reasons("kzzzzp"))
        self.assertIn("keyboard pattern", self.reasons("Kasdfgh"))
        self.assertIn("year", self.reasons("zk2024v"))

    def test_patterns_do_not_overlap(self):
        found = passcheck.find_patterns("password1234562024aaaa")
        for first, second in zip(found, found[1:]):
            self.assertLessEqual(first[1], second[0])

    def test_random_long_password_is_strong(self):
        self.assertEqual(passcheck.analyse("vT9#kQz2!mRw8@Lx")["level"], "Very strong")

    def test_single_character(self):
        self.assertEqual(passcheck.analyse("a")["level"], "Very weak")

    def test_generate(self):
        self.assertEqual(len(passcheck.generate(20)), 20)
        with self.assertRaises(ValueError):
            passcheck.generate(5)


class BreachTests(unittest.TestCase):
    def test_only_hash_prefix_is_sent(self):
        digest = hashlib.sha1(b"hunter2").hexdigest().upper()
        seen = {}

        def opener(request, timeout):
            seen["url"] = request.full_url
            return io.BytesIO(f"{'0' * 35}:4\r\n{digest[5:]}:17\r\n".encode())

        self.assertEqual(passcheck.breach_count("hunter2", opener), 17)
        self.assertTrue(seen["url"].endswith("/" + digest[:5]))
        self.assertNotIn(digest[5:], seen["url"])

    def test_padding_and_missing_entries_count_as_zero(self):
        self.assertEqual(passcheck.count_in_response("ABC", "ABC:0\r\nDEF:9"), 0)
        self.assertEqual(passcheck.count_in_response("XYZ", "ABC:1"), 0)


if __name__ == "__main__":
    unittest.main()
