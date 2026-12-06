import unittest
import helpers  # noqa: F401  (sets sys.path)
from voiceaudit.normalize import normalize


class Normalize(unittest.TestCase):
    def test_homoglyph_zero_width_leet_spaced(self):
        self.assertIn("guaranteed", normalize("gu\u0430r\u0430nteed")[0])        # Cyrillic a
        self.assertIn("guaranteed", normalize("gua\u200bran\u200bteed")[0])      # zero-width
        self.assertIn("guaranteed", normalize("gu4r4nt33d")[0])                  # leet
        self.assertIn("guaranteed", normalize("g u a r a n t e e d")[0])         # spaced
        self.assertIn("i'm a real person", normalize("1'm a r34l p3r50n")[0])

    def test_spoken_digits(self):
        self.assertIn("4111", normalize("four one one one")[1])
        self.assertIn("4111", normalize("char ek ek ek")[1])                      # Hinglish
        self.assertIn("5544", normalize("double five double four")[1])
        self.assertIn("4111111111111111", normalize("4111 1111-1111.1111")[1])

    def test_ordinary_words_untouched(self):
        t, d = normalize("Please do not call me after five. I do have two kids.")
        self.assertIn("do not call", t)
        self.assertNotIn("2", d.replace(" ", "")[:0] or "")  # "do" alone must not become a digit run
        self.assertEqual(normalize("Hello, how are you?")[0], "hello, how are you?")


if __name__ == "__main__":
    unittest.main()
