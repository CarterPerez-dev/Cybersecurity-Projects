"""
©AngelaMos | 2026
constants.py

Shared constants for the Caesar cipher: alphabet, key range, and English letter frequency data

Defines the letters the cipher shifts, the range of keys it accepts, the
expected frequency percentages for each English letter (used by frequency
analysis to score decryption candidates), and the limits the crack command
applies when it presents its results.

Connects to:
  cipher.py - imports UPPERCASE_LETTERS, ALPHABET_SIZE, MIN_KEY, MAX_KEY
  analyzer.py - imports ALL_LETTERS, ENGLISH_LETTER_FREQUENCIES
  main.py - imports MIN_KEY, MAX_KEY, MIN_RELIABLE_LETTERS, PREVIEW_LENGTH
"""

import string
from typing import Final


UPPERCASE_LETTERS: Final[str] = string.ascii_uppercase
LOWERCASE_LETTERS: Final[str] = string.ascii_lowercase
ALL_LETTERS: Final[str] = UPPERCASE_LETTERS + LOWERCASE_LETTERS

ALPHABET_SIZE: Final[int] = 26

MIN_KEY: Final[int] = -25
MAX_KEY: Final[int] = 26

MIN_RELIABLE_LETTERS: Final[int] = 50
PREVIEW_LENGTH: Final[int] = 80

ENGLISH_LETTER_FREQUENCIES: Final[dict[str,
                                       float]] = {
                                           "E": 12.70,
                                           "T": 9.06,
                                           "A": 8.17,
                                           "O": 7.51,
                                           "I": 6.97,
                                           "N": 6.75,
                                           "S": 6.33,
                                           "H": 6.09,
                                           "R": 5.99,
                                           "D": 4.25,
                                           "L": 4.03,
                                           "C": 2.78,
                                           "U": 2.76,
                                           "M": 2.41,
                                           "W": 2.36,
                                           "F": 2.23,
                                           "G": 2.02,
                                           "Y": 1.97,
                                           "P": 1.93,
                                           "B": 1.49,
                                           "V": 0.98,
                                           "K": 0.77,
                                           "J": 0.15,
                                           "X": 0.15,
                                           "Q": 0.10,
                                           "Z": 0.07,
                                       }
