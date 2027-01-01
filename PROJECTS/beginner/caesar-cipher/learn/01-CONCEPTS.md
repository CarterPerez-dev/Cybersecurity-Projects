# Core Security Concepts

This document explains the security concepts you'll encounter while building this project. These are not just definitions, we'll dig into why they matter and how they actually work.

## Substitution Ciphers

### What It Is

A substitution cipher replaces each letter in your message with a different letter according to a fixed rule. Caesar cipher is the simplest version: shift every letter by the same amount. If your key is 3, A becomes D, B becomes E, and so on until Z wraps back to C.

### Why It Matters

Substitution ciphers were state of the art cryptography for centuries. According to the Roman historian Suetonius, Julius Caesar used this method, with a shift of three, for the confidential parts of his private letters. Understanding why they fail teaches you that security through obscurity doesn't work when the underlying pattern is too simple.

### How It Works

The transformation is just modular arithmetic on alphabet positions:
```
Encryption: ciphertext_position = (plaintext_position + key) % 26
Decryption: plaintext_position = (ciphertext_position - key) % 26
```

For example, encrypting "HELLO" with key=3:
```
H (position 7)  → (7+3) % 26 = 10 → K
E (position 4)  → (4+3) % 26 = 7  → H
L (position 11) → (11+3) % 26 = 14 → O
L (position 11) → (11+3) % 26 = 14 → O
O (position 14) → (14+3) % 26 = 17 → R

Result: KHOOR
```

### Common Attacks

1. **Brute Force** - Try all 26 possible keys. With modern computers this takes milliseconds. The key space is too small.
2. **Frequency Analysis** - English text has known letter frequencies. E appears 12.7% of the time, T about 9%, Z only 0.07%. These patterns survive Caesar encryption.
3. **Known Plaintext** - If you know even part of the message, you can calculate the key immediately. One plaintext/ciphertext pair reveals everything.

### Defense Strategies

You can't defend Caesar cipher. It's fundamentally broken. But the lessons apply to stronger ciphers:
- Larger key spaces make brute force impractical (this is why AES uses 128+ bit keys)
- Randomization breaks frequency patterns (modern ciphers use different transformations for each block)
- Authenticated encryption prevents known plaintext attacks from being useful

## Frequency Analysis

### What It Is

A statistical attack that exploits the non-uniform distribution of letters in natural language. In English, E is the most common letter. In Caesar-encrypted English, some other letter will be most common, but it's still E underneath. By comparing the frequency distribution of the ciphertext to known English frequencies, you can score how likely a given shift is correct.

### Why It Matters

Al-Kindi described this technique in the 9th century, over a thousand years ago. It broke all simple substitution ciphers and stayed relevant until polyalphabetic ciphers like Vigenère were developed. Modern cryptanalysis still uses statistical attacks, just against more complex patterns.

### How It Works

The chi-squared test measures how far an observed distribution differs from an expected one:
```
χ² = Σ ((observed - expected)² / expected)
```

Lower scores mean better matches. The `FrequencyAnalyzer` class in `analyzer.py` calculates this:
```python
@staticmethod
def count_letters(text: str) -> Counter[str]:
    return Counter(char.upper() for char in text if char in ALL_LETTERS)

def calculate_chi_squared(self, text: str) -> float:
    letter_counts = self.count_letters(text)

    if not letter_counts:
        return float("inf")

    total_letters = letter_counts.total()
    chi_squared = 0.0

    for letter, expected_freq in self.reference_frequencies.items():
        observed_count = letter_counts.get(letter, 0)
        expected_count = (expected_freq / 100) * total_letters

        if expected_count > 0:
            chi_squared += ((observed_count - expected_count)**2) / expected_count

    return chi_squared
```

### Common Pitfalls

**Mistake 1: Not handling case properly**
```python
# Bad - misses lowercase letters
def count_letters(text):
    return Counter(c for c in text if c.isupper())

# Good - count both cases as the same letter
def count_letters(text):
    return Counter(c.upper() for c in text if c in string.ascii_letters)
```

Frequency analysis needs all letters. `count_letters()` converts each one to uppercase as it counts.

**Mistake 2: Including non-letters in frequency counts**

Spaces, punctuation, and numbers will skew your statistics. So will letters the cipher never shifts: `isalpha()` is also true for `é` and `П`, but they look the same under every key and have no entry in the frequency table. The code only counts A to Z, which is what `ALL_LETTERS` holds.

**Mistake 3: Short text gives unreliable results**

You need at least 50-100 letters for frequency analysis to work. With "HI" encrypted, there's not enough data, and `crack` prints a low confidence note for anything under 50 letters. With no letters at all, `calculate_chi_squared()` returns `float("inf")` and `crack` reports an error instead of guessing.

## Brute Force Attacks

### What It Is

Simply trying every possible key until you find one that works. For Caesar cipher, that's only 26 attempts. Your computer can do millions of attempts per second, so this is instant.

### Why It Matters

Brute force sets the absolute maximum security of any cipher. Even with perfect implementation, if the key space is too small, the cipher is broken. This is why password complexity matters: each additional character multiplies the search space exponentially.

### How It Works

The `CaesarCipher.crack()` method in `cipher.py` implements this:
```python
@staticmethod
def crack(ciphertext: str, alphabet: str | None = None) -> list[tuple[int, str]]:
    results = []
    for shift in range(ALPHABET_SIZE):
        cipher = CaesarCipher(key=shift, alphabet=alphabet)
        decrypted = cipher.decrypt(ciphertext)
        results.append((shift, decrypted))
    return results
```

Try shift 0, shift 1, shift 2, all the way to shift 25. Return all results and let frequency analysis pick the best one.

### Key Space Analysis
```
Caesar cipher:     26 possible keys (4.7 bits)
4-digit PIN:       10,000 possibilities (13.3 bits)
8-char password:   ~218 trillion possibilities (47.6 bits if using a-z, A-Z, 0-9)
AES-128:           2^128 ≈ 3.4 x 10^38 possibilities (128 bits)
```

N bits means 2^N possibilities. In 1998, a machine built by the Electronic Frontier Foundation found a DES key, one of 2^56, in less than three days. Caesar is laughably weak.

## How These Concepts Relate
```
Substitution Cipher (weak pattern)
    ↓
preserves letter frequencies
    ↓
Frequency Analysis (detects pattern)
    ↓
scores all possible keys
    ↓
Brute Force (tries all keys)
    ↓
Cipher is broken
```

The vulnerability chain: simple substitution creates a detectable pattern, frequency analysis exploits that pattern, brute force makes trying all keys practical.

## Industry Standards and Frameworks

### OWASP Top 10

This project addresses:
- **A02:2021 - Cryptographic Failures** - Demonstrates why weak cryptographic algorithms fail. Shows proper key validation (though the algorithm itself is pedagogical, not production-ready).

### MITRE ATT&CK

Relevant techniques:
- **T1552.001** - Unsecured Credentials: Credentials In Files - Attackers search disks for stored passwords. Scrambling a password with something like Caesar does not protect it (see Case Study 2)
- **T1140** - Deobfuscate/Decode Files or Information - Malware decodes its own hidden strings and files when it runs. If the hiding is only a letter shift, an analyst can undo it the way this tool does

### CWE

Common weakness enumerations covered:
- **CWE-327** - Use of a Broken or Risky Cryptographic Algorithm - Caesar cipher is the textbook example
- **CWE-326** - Inadequate Encryption Strength - 4.7 bits of key strength is inadequate for anything

## Real World Examples

### Case Study 1: Zodiac Killer Ciphers (1969)

The Zodiac Killer sent encrypted messages to newspapers. His first cipher, Z408, was a homophonic substitution: common letters get several symbols each, which flattens the letter counts that frequency analysis relies on. It was still solved within days, by hand, by a schoolteacher and his wife.

What happened: The killer used 54 different symbols, but each one still stood for a single letter. Donald and Bettye Harden guessed that the word "kill" would appear and worked outward from there, because every correct guess filled in more of the text. The Z340 cipher took 51 years to crack (finally solved in 2020) because it combined homophonic substitution with transposition, so the letters were out of order as well as disguised.

How this could have been prevented: Modern encryption with proper key length and randomization. Using ROT13 or Caesar on sensitive data is security theater.

### Case Study 2: Netscape Mail Passwords (1999)

In December 1999, Tim Hollebeek and John Viega of Reliable Software Technologies worked out how Netscape scrambled the mail password it saved on a user's computer. [Their write-up](https://web.archive.org/web/20010707164952/http://www.cigital.com/news/bad-crypto-tech.html) lists four steps: a substitution cipher "very similar to ROT13" (Caesar with shift=13), reversing the bytes, an XOR with a constant key, and regrouping the bits. Any program that could read the scrambled password could recover the real one.

What happened: The two of them broke it in eight hours without looking at Netscape's code. They saved passwords of their own choosing, starting with a single character, and watched how the output changed. This is the known plaintext attack from earlier on this page, with the attacker picking the plaintext.

What defenses failed: The XOR key never changed, so the only secret was the method itself, and four weak steps in a row did not add up to a strong one. Netscape said the scheme was weak on purpose, so that experts could help people who forgot their password.

Lesson: Never use Caesar cipher (or ROT13) for anything security-sensitive. A server that only checks passwords should store a bcrypt, scrypt, or Argon2 hash. A mail program needs the real password to log in, so it should keep it in the operating system's credential store.

## Testing Your Understanding

Before moving to the architecture, make sure you can answer:

1. If you encrypt "ATTACK AT DAWN" with key=7, will the letter A always encrypt to the same letter? Why does this matter for security?

2. You intercept "WKLV LV D WHVW" and know it's encrypted with Caesar. Describe two different ways to decrypt it without brute forcing all 26 keys.

3. Why does frequency analysis work on Caesar cipher but not on modern ciphers like AES?

If these questions feel unclear, re-read the relevant sections. The implementation will make more sense once these fundamentals click.

## Further Reading

**Essential:**
- "The Code Book" by Simon Singh - Chapter on historical ciphers explains Caesar and frequency analysis with great examples
- Wikipedia: Chi-squared test - Mathematical foundation for the statistical scoring

**Deep dives:**
- "Applied Cryptography" by Bruce Schneier - Chapter 1 covers why classical ciphers fail
- Al-Kindi's original manuscript on frequency analysis (translated versions available)

**Historical context:**
- David Kahn's "The Codebreakers" - History of secret communication from ancient times to the Internet (1996 edition)
