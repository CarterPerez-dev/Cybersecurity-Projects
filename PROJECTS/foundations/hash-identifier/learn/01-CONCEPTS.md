# Concepts

This page builds up the ideas you need to understand the code. We start from "what is a hash" and end at "here is exactly why a 32-character hex string is probably MD5." No prior security knowledge required.

## 1. What is a hash?

A **cryptographic hash function** takes any input — a single byte, a password, a 4GB video file — and produces a fixed-length output that looks like random garbage. Same input always gives the same output. Different inputs give different outputs. And critically: if you only have the output, you cannot work backwards to the input.

Picture it as a kitchen blender that only goes forwards:

```
"password"  ─────► [ MD5 blender ] ─────►  5f4dcc3b5aa765d61d8327deb882cf99
"hello"     ─────► [ MD5 blender ] ─────►  5d41402abc4b2a76b9719d911017c592
"hello!"    ─────► [ MD5 blender ] ─────►  5a8dd3ad0756a93ded72b823b19dd877
                          │
                          └─ change ONE character → totally different output
```

A few properties that fall out of this:

- **Deterministic.** Same input, same output, every single time. This is the whole reason hashes are useful — you can store the hash of a password, and when someone logs in you re-hash what they typed and compare.
- **Fixed-length output.** Whether you hash `"a"` or the entire Bible, MD5 always produces 32 hex characters. SHA-256 always produces 64. This length is the first big clue we use to identify which algorithm was used.
- **One-way.** You can go from password → hash, but not from hash → password. There is no "un-hash" button. The only way to figure out which password produced a hash is to *guess passwords and hash them yourself* until you get a match. That guessing is what hashcat does.
- **Avalanche effect.** Change one letter of the input and the entire output changes. `"password"` and `"Password"` produce hashes that look nothing alike.

If you want to play with this for yourself, in a Python REPL (`uv run python`):

```python
>>> import hashlib
>>> hashlib.md5(b"password").hexdigest()
'5f4dcc3b5aa765d61d8327deb882cf99'
>>> hashlib.md5(b"Password").hexdigest()
'dc647eb65e6711e155375218212b3964'
```

The `b"..."` syntax means "this is bytes, not text" — hash functions work on raw bytes, not characters. Don't worry about that distinction yet; just notice that one letter change produced a completely different hash.

## 2. Why hashes exist (the password storage problem)

Imagine you run a website. Users sign up with a password. The naive thing to do is store passwords in your database directly:

```
+----------+------------+
| username | password   |
+----------+------------+
| alice    | hunter2    |
| bob      | letmein    |
+----------+------------+
```

This is a catastrophe waiting to happen. The moment somebody breaches your database — and someone always eventually does — every user is exposed. Worse, since people [reuse passwords across sites](https://haveibeenpwned.com/Passwords), the attacker now has the keys to Alice's bank, Alice's email, and Alice's Netflix.

The fix is to never store the password itself. Store its hash:

```
+----------+----------------------------------+
| username | password_hash                    |
+----------+----------------------------------+
| alice    | 2ab96390c7dbe3439de74d0c9b0b1767 |  ← MD5("hunter2")
| bob      | 0d107d09f5bbe40cade3de5c71e9e9b7 |  ← MD5("letmein")
+----------+----------------------------------+
```

When Alice logs in, you hash what she just typed and compare it to the stored hash. If they match, she gets in. You never knew her password and you never have to.

The attacker who steals this database now has hashes, not passwords. They have to *guess* every password by hashing candidate passwords and comparing. With a fast hash like MD5, a modern GPU can try billions of guesses per second. With a slow hash like bcrypt, it can try only thousands. That's the entire reason modern systems use slow hashes — not because they're "more secure" in some abstract way, but because they make guessing *expensive*.

## 3. Real breaches that turned on hash identification

Identifying the hash format is the *first move* in every password-leak story. Until you know what algorithm made the hashes, nothing else happens.

**[2012 LinkedIn breach](https://en.wikipedia.org/wiki/2012_LinkedIn_hack)** — 6.5 million unsalted SHA-1 hashes leaked. Forty hex characters each, so the format was easy to spot. Four years later it turned out that the thieves had taken far more: [117 million accounts with an email address and a hashed password](https://www.vice.com/en/article/another-day-another-hack-117-million-linkedin-emails-and-password/). A site that got hold of that data said it cracked 90% of the passwords in 72 hours. SHA-1 is fast, and the passwords had no salt (more on salt below).

**[2013 Adobe breach](https://krebsonsecurity.com/2013/10/adobe-breach-impacted-at-least-38-million-users/)** — 153 million accounts, with passwords stored using 3DES encryption (not even hashing) and no unique salts. The lack of unique salts meant identical passwords produced identical ciphertext. Researchers could see, just by looking at the dump, which 1.9 million accounts shared the password `123456`.

**[2014 Yahoo breach](https://en.wikipedia.org/wiki/Yahoo!_data_breaches)** — more than 500 million accounts, made public in 2016. Most of the passwords were hashed with bcrypt, which is hard to crack, and the rest possibly with older algorithms like MD5, which is not. In a mix like that, telling the two apart is the first task. (An earlier Yahoo breach, in August 2013, hit all 3 billion accounts.)

**[2019 Collection #1](https://www.troyhunt.com/the-773-million-record-collection-1-data-reach/)** — 1.16 billion pairs of an email address and a password, collected from many older breaches and covering 773 million addresses. The person who shared it called the databases "dehashed." Somebody had already identified and cracked the hashes, so the list held plain passwords, ready to be tried on other sites.

The pattern is the same every time: dump appears → identify the algorithm → decide whether cracking is feasible → reach for hashcat.

## 4. The three signals a hash leaks about itself

This is the heart of the tool. A hash string carries up to three clues about its own origin: its **prefix**, its **length**, and its **character set**. We use these in order, strongest first.

### Signal 1: prefix (the strongest clue)

Most password hashes are stored as a string that describes itself: a marker that announces the algorithm, then everything needed to check a password against it. There are two ways to write such a string.

The newer one is the **PHC string format** (PHC stands for "Password Hashing Competition," the contest that gave us Argon2 in 2015). It follows a written standard, and every setting is spelled out as `name=value`:

```
$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$30qzyWwD2lSUUirCQ2HnpzpY0e/8M99L
^^^^^^^^^^
 │
 └─ "I am an Argon2id hash. You don't have to guess."
```

The older one is the **Modular Crypt Format**, or MCF. It grew out of the `crypt` function in Unix. The idea is the same, a short id between two `$` signs, but what comes after it is up to each algorithm. The `12` below is bcrypt's cost factor, and you just have to know that:

```
$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW
^^^^
 │
 └─ "I am a bcrypt hash, variant 2b, cost factor 12."
```

When a hash announces itself like this, identification is essentially free — you just compare prefixes. The tool reports **HIGH confidence** for prefix matches because the hash literally told you what it is. The PHC spec is documented [here](https://c2sp.org/phc-strings) if you want the full grammar.

Plain MD5 and SHA-1 do *not* do this. They give you the raw hex digest with no prefix, so we have to fall back on weaker clues. That is what signals 2 and 3 are for.

Here's a non-exhaustive cheat sheet of common prefixes. The full table is in `hash_identifier.py` under `PREFIX_RULES`:

| Prefix             | Algorithm           | Where you see it                                |
| ------------------ | ------------------- | ----------------------------------------------- |
| `$argon2id$`       | Argon2id            | Modern web apps, the current gold standard      |
| `$2b$`             | bcrypt              | Workhorse for the past 15 years                 |
| `$y$`              | yescrypt            | `/etc/shadow` on current Debian, Ubuntu, Fedora |
| `$6$`              | SHA-512 crypt       | `/etc/shadow` on older Linux systems            |
| `$apr1$`           | Apache MD5-crypt    | `.htpasswd` files (Apache basic auth)           |
| `$wp$2y$`          | WordPress bcrypt    | WordPress 6.8 and newer                         |
| `$P$`              | phpass              | WordPress before 6.8 and other PHP apps         |
| `pbkdf2_sha256$`   | Django PBKDF2       | Default for Django web apps                     |
| `{SSHA}`           | LDAP salted SHA-1   | LDAP directory passwords                        |

### Signal 2: length (the second-strongest clue)

Hash functions emit fixed-length output. If you see no prefix but you have 64 hex characters, you can be confident it came from one of the 256-bit hash family (SHA-256, SHA3-256, BLAKE2s-256, RIPEMD-256). Each algorithm always emits the same number of bytes:

```
algorithm        bytes      hex chars
─────────────────────────────────────
MD5              16           32
SHA-1            20           40
SHA-224          28           56
SHA-256          32           64
SHA-384          48           96
SHA-512          64          128
```

The reason the number of hex characters is double the number of bytes: each byte is 8 bits, but a hex character represents only 4 bits (one of 16 possible values: `0-9a-f`). So you need two hex characters per byte.

Length narrows the field but rarely picks a unique winner. 32 hex characters could be MD5, NTLM, MD4, or RIPEMD-128 — they all produce 128 bits of output. So when the tool matches on length, it reports **MEDIUM confidence** for the most likely algorithm at that length and **LOW** for the rest. "Most likely" means "most common in the wild in 2026" — MD5 vastly outranks RIPEMD-128.

### Signal 3: charset (used as a sanity check)

The character set of the hash narrows things further. Three common alphabets show up:

- **Hex:** only `0-9a-f` (or `0-9A-F` if uppercase). Used by raw MD5, SHA-family, NTLM, etc.
- **Base64-ish:** `0-9A-Za-z+/=`. Used by LDAP and some Java password formats.
- **crypt(3) base64:** a peculiar alphabet `./0-9A-Za-z` (note the `.` and `/` at the start, no `=` for padding). Used by bcrypt and the old Unix crypt formats.

A string with `+` in it is *not* a hex hash. A string with `*` followed by 40 uppercase hex characters is almost certainly MySQL5 (and only MySQL5 — because MySQL prints its hashes using the `%02X` C format specifier, which is uppercase-only).

Charset alone rarely identifies anything, but it's the tiebreaker that lets us *rule things out*. For example, the helper `_is_mysql5` in the code refuses to match if the body is lowercase, because real MySQL5 output is always uppercase. Better to say "I don't know" than to lie with confidence.

## 5. Salts (a quick detour)

You'll see the word **salt** all over the place when you read about password hashing. A salt is a unique random string that you mix into the password before hashing, then store alongside the hash:

```
hash = bcrypt("hunter2" + random_salt_for_alice)
```

The point of a salt is to make every user's hash *different*, even if two users picked the same password. Without salts, you can sort the database by hash column, count duplicates, and immediately learn which password is most popular (this is exactly how researchers learned `123456` was Adobe's most popular password — no cracking required).

Salts also defeat **rainbow tables**: precomputed lookup tables that map `hash → password` for billions of common passwords. With a unique salt per user, every entry in the rainbow table would have to be recomputed for *every salt*, which is infeasible.

A bcrypt hash like `$2b$12$EixZaYVK1fsbw1ZfbX3OXe...` contains the salt right there in the string (the `EixZaYVK1fsbw1ZfbX3OXe` part). That's not a security problem — the salt is supposed to be public. Its job is to make every hash unique, not to be secret.

## 6. Why identification has to come first

A cracking tool has to know which algorithm to try. This is how you tell it:

```bash
# Hashcat, mode 0 (MD5):
hashcat -m 0 -a 0 5f4dcc3b5aa765d61d8327deb882cf99 wordlist.txt

# Hashcat, mode 3200 (bcrypt):
hashcat -m 3200 -a 0 '$2b$12$EixZaY...' wordlist.txt

# John the Ripper, --format=raw-md5:
john --format=raw-md5 --wordlist=wordlist.txt hashes.txt
```

You can leave that part out, and both tools will guess from the shape of the hash, the same way ours does. The guess only gets you so far. Several algorithms share a shape: give the MD5 hash above to `hashcat --identify` and it lists about a dozen modes that fit, with MD5, NTLM, and MD4 among them. When more than one mode fits, hashcat refuses to choose and asks you for `-m`. John does choose, and has `--format` for when it chose wrong. Either way, a person has to work out what the hash really is.

What happens if you pick wrong? If the shapes differ, not much. hashcat won't even load a bcrypt hash in MD5 mode, and it tells you so right away. The mistake that costs you is between two hashes of the *same* shape. Give hashcat an NTLM hash in MD5 mode and nothing looks wrong. It works through your whole wordlist and finds nothing, even if the password is in there. So *before* you crack, you identify, and you use everything you know about where the hash came from. One that was taken from a Windows machine is much more likely to be NTLM than MD5.

This is why a tool like the one in this project (and the older [`hashid`](https://github.com/psypanda/hashID) and [`hash-identifier`](https://github.com/blackploit/hash-identifier) projects it's inspired by) exists. It is the first step. Our tool is a beginner-friendly clone of that idea, written so you can read every line and understand every decision.

## 7. The tradeoff this tool is making

We could theoretically achieve higher accuracy by trying every algorithm and computing diagnostics. We don't. We make decisions from *string shape alone*:

- We never run any hash function.
- We never make network requests.
- We never touch the filesystem.
- We never call any external tool.

This makes the tool **fast** (instant), **safe** (impossible to leak data), and **trivially testable** (every test is "given input X, expect output Y"). It's a pure function, in the mathematical sense — same input always gives same output, no side effects.

The cost is that we sometimes report multiple candidates with MEDIUM/LOW confidence. We could in principle pick a winner if we tried each algorithm against a known wordlist — but that's a different tool. That tool is the cracker, and it lives in `PROJECTS/beginner/hash-cracker`. Our tool's whole job is to point you at the *right cracker mode* in the first place.

## 8. What the tool will and will not do

| Will                                                  | Will not                                            |
| ----------------------------------------------------- | --------------------------------------------------- |
| Identify common password hashes by prefix             | Crack any hash                                      |
| Identify common hex hashes by length                  | Compute hashes for you                              |
| Recognize MySQL5, NetNTLM, DES crypt by shape         | Call hashcat or john for you                        |
| Tell you "that's a JWT" or "that's base64, decode it" | Tell you the password                               |
| Print ranked candidates with confidence and reasoning | Make network requests                               |
| Run as a one-shot CLI in milliseconds                 | Touch the filesystem                                |

## 9. Where to go from here

Now that you know *what* the tool is doing and *why*, read **[02-ARCHITECTURE.md](./02-ARCHITECTURE.md)** to see how the code is structured into a six-step decision pipeline. Then **[03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md)** walks the actual Python file with you, function by function.
