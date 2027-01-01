"""
©AngelaMos | 2026
test_analyzer.py

Tests for FrequencyAnalyzer covering chi-squared scoring and candidate ranking

Tests:
  the score is the chi-squared statistic, compared with values worked out by hand
  chi-squared scoring distinguishes English text from gibberish
  text with no letters A to Z returns infinity
  characters the cipher never shifts do not affect the score
  rank_candidates() orders results by score ascending
  end-to-end crack-and-rank against a known plaintext
  reference frequencies cover the alphabet and add up to 100 percent

Connects to:
  analyzer.py - the class under test
  cipher.py - crack() output used as input to rank_candidates()
  constants.py - the reference frequency table
"""

import string

import pytest

from caesar_cipher.analyzer import FrequencyAnalyzer
from caesar_cipher.cipher import CaesarCipher
from caesar_cipher.constants import ENGLISH_LETTER_FREQUENCIES


class TestReferenceFrequencies:
    def test_every_letter_has_a_frequency(self) -> None:
        """
        Confirms the reference table holds exactly the 26 uppercase letters
        """
        assert sorted(ENGLISH_LETTER_FREQUENCIES) == list(string.ascii_uppercase)

    def test_frequencies_add_up_to_one_hundred_percent(self) -> None:
        """
        Confirms no entry is off by more than two-decimal rounding can explain
        """
        total = sum(ENGLISH_LETTER_FREQUENCIES.values())
        assert total == pytest.approx(100, abs = 0.05)


class TestFrequencyAnalyzer:
    @pytest.mark.parametrize("text", ["E", "EEEE", "ZZZ"])
    def test_calculate_chi_squared_matches_a_value_worked_out_by_hand(
        self,
        text: str
    ) -> None:
        """
        Confirms a text of one repeated letter scores its length times one less than
        the inverse of the share that letter has in English
        """
        share = ENGLISH_LETTER_FREQUENCIES[text[0]] / 100
        by_hand = len(text) * (1 / share - 1)
        score = FrequencyAnalyzer().calculate_chi_squared(text)
        assert score == pytest.approx(by_hand, rel = 1e-3)

    def test_calculate_chi_squared_tells_english_from_gibberish(self) -> None:
        """
        Confirms an English sentence scores far below a text made of rare letters
        """
        analyzer = FrequencyAnalyzer()
        english = analyzer.calculate_chi_squared("THE SHIP LEAVES THE HARBOR AT DAWN")
        gibberish = analyzer.calculate_chi_squared("ZZZZZ QQQQQ XXXXX")
        assert english * 100 < gibberish

    def test_calculate_chi_squared_empty_string(self) -> None:
        """
        Confirms an empty string returns infinity since there are no letters to score
        """
        analyzer = FrequencyAnalyzer()
        assert analyzer.calculate_chi_squared("") == float("inf")

    @pytest.mark.parametrize("text", ["12345", "Привет", "ßß"], ids = ascii)
    def test_calculate_chi_squared_no_letters_to_shift(self, text: str) -> None:
        """
        Confirms text with nothing from A to Z scores as badly as an empty string
        """
        analyzer = FrequencyAnalyzer()
        assert analyzer.calculate_chi_squared(text) == float("inf")

    def test_calculate_chi_squared_ignores_other_scripts(self) -> None:
        """
        Confirms letters outside A to Z leave the score of the rest unchanged
        """
        analyzer = FrequencyAnalyzer()
        mixed = analyzer.calculate_chi_squared("the quick brown fox é ß Привет")
        assert mixed == analyzer.calculate_chi_squared("the quick brown fox")

    def test_score_text_lowercase(self) -> None:
        """
        Confirms score_text returns a non-negative float for lowercase input
        """
        analyzer = FrequencyAnalyzer()
        score = analyzer.score_text("hello world")
        assert isinstance(score, float)
        assert score >= 0

    def test_rank_candidates_orders_by_score(self) -> None:
        """
        Confirms candidates are sorted so the most English-like text ranks first
        """
        analyzer = FrequencyAnalyzer()
        candidates = [
            (0,
             "gibberish zzz"),
            (1,
             "the quick brown fox"),
            (2,
             "qqq xxx zzz"),
        ]
        ranked = analyzer.rank_candidates(candidates)

        assert len(ranked) == 3
        assert ranked[0][1] == "the quick brown fox"
        assert ranked[0][2] < ranked[1][2]
        assert ranked[1][2] < ranked[2][2]

    def test_rank_candidates_with_actual_cipher(self) -> None:
        """
        Encrypts known text, brute-forces all shifts, and confirms the correct key ranks first
        """
        cipher = CaesarCipher(key = 3)
        plaintext = "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG"
        ciphertext = cipher.encrypt(plaintext)

        candidates = CaesarCipher.crack(ciphertext)
        analyzer = FrequencyAnalyzer()
        ranked = analyzer.rank_candidates(candidates)

        best_shift, best_text, _best_score = ranked[0]
        assert best_shift == 3
        assert best_text == plaintext

    def test_rank_candidates_empty_list(self) -> None:
        """
        Confirms an empty candidate list returns an empty ranked list
        """
        analyzer = FrequencyAnalyzer()
        ranked = analyzer.rank_candidates([])
        assert ranked == []
