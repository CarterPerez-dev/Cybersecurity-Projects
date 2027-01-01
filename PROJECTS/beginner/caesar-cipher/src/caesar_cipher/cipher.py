"""
©AngelaMos | 2026
cipher.py

Caesar cipher with encrypt, decrypt, and brute-force crack methods

Provides the CaesarCipher class that performs letter shifting for a given
key while preserving case, spaces, and punctuation. An optional alphabet
changes the order the letters are shifted through. The static crack()
method generates all 26 possible decryptions without needing the key,
leaving ranking to the analyzer layer.

Connects to:
  constants.py - imports UPPERCASE_LETTERS, ALPHABET_SIZE, MIN_KEY, MAX_KEY
  main.py - encrypt and decrypt commands instantiate CaesarCipher, crack calls crack()
  analyzer.py - main.py passes crack() output to FrequencyAnalyzer for ranking
"""

from caesar_cipher.constants import (
    ALPHABET_SIZE,
    MAX_KEY,
    MIN_KEY,
    UPPERCASE_LETTERS,
)


class CaesarCipher:
    """
    Caesar cipher implementation with configurable shift key and alphabet support
    """
    def __init__(self, key: int, alphabet: str | None = None) -> None:
        """
        Initialize Caesar cipher with shift key and optional custom alphabet
        """
        if not MIN_KEY <= key <= MAX_KEY:
            msg = f"Key must be between {MIN_KEY} and {MAX_KEY}, got {key}"
            raise ValueError(msg)

        letters = UPPERCASE_LETTERS if alphabet is None else alphabet.upper()

        if sorted(letters) != sorted(UPPERCASE_LETTERS):
            msg = "Alphabet must contain each letter from A to Z exactly once"
            raise ValueError(msg)

        self.key = key % ALPHABET_SIZE
        self.uppercase = letters
        self.lowercase = letters.lower()

    def _shift_char(self, char: str, shift: int) -> str:
        """
        Shift a single character by the specified amount while preserving case
        """
        if char in self.uppercase:
            idx = self.uppercase.index(char)
            return self.uppercase[(idx + shift) % ALPHABET_SIZE]
        if char in self.lowercase:
            idx = self.lowercase.index(char)
            return self.lowercase[(idx + shift) % ALPHABET_SIZE]
        return char

    def encrypt(self, plaintext: str) -> str:
        """
        Encrypt plaintext using the configured shift key
        """
        return "".join(self._shift_char(char, self.key) for char in plaintext)

    def decrypt(self, ciphertext: str) -> str:
        """
        Decrypt ciphertext using the configured shift key
        """
        return "".join(self._shift_char(char, -self.key) for char in ciphertext)

    @staticmethod
    def crack(ciphertext: str, alphabet: str | None = None) -> list[tuple[int, str]]:
        """
        Attempt all possible shifts to decrypt ciphertext without knowing the key
        """
        results = []
        for shift in range(ALPHABET_SIZE):
            cipher = CaesarCipher(key = shift, alphabet = alphabet)
            decrypted = cipher.decrypt(ciphertext)
            results.append((shift, decrypted))
        return results
