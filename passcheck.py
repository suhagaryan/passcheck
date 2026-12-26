#!/usr/bin/env python3
"""Check how guessable a password is, and whether it appears in known breaches."""
import argparse
import getpass
import hashlib
import math
import secrets
import string
import sys
import urllib.error
import urllib.request

COMMON = set("""password admin welcome login letmein master dragon monkey qwerty football cricket
iloveyou sunshine princess shadow superman batman secret india hello freedom whatever trustno
starwars summer winter spring autumn monday friday january december google facebook computer
internet samsung michael jordan charlie pass user root test guest default changeme access love
money killer pokemon mustang baseball ninja hunter soccer cookie""".split())
KEYBOARD = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t"})
LEVELS = [(28, "Very weak"), (40, "Weak"), (60, "Fair"), (80, "Strong"), (math.inf, "Very strong")]


def _runs(text, same_step):
    """Yield (start, end) for runs of 3+ characters where each step is in same_step."""
    start = 0
    step = None
    for i in range(1, len(text) + 1):
        diff = ord(text[i]) - ord(text[i - 1]) if i < len(text) else None
        if diff is not None and diff in same_step and (step is None or diff == step):
            step = diff
            continue
        if i - start >= 3:
            yield start, i
        start, step = (i - 1, diff) if diff in same_step else (i, None)


def find_patterns(password):
    """Return non-overlapping weak patterns as (start, end, reason, bits)."""
    low = password.lower()
    plain = low.translate(LEET)
    found = []
    for text in {low, plain}:
        for word in COMMON:
            at = text.find(word)
            while at != -1:
                found.append((at, at + len(word), "common word", 11))
                at = text.find(word, at + 1)
    found += [(a, b, "sequence", 6) for a, b in _runs(low, {1, -1})]
    found += [(a, b, "repeated character", 5) for a, b in _runs(low, {0})]
    for row in KEYBOARD:
        for line in (row, row[::-1]):
            for size in range(len(line), 3, -1):
                for i in range(len(line) - size + 1):
                    at = low.find(line[i:i + size])
                    if at != -1:
                        found.append((at, at + size, "keyboard pattern", 7))
    for i in range(len(low) - 3):
        if low[i:i + 4].isascii() and low[i:i + 4].isdigit() and 1940 <= int(low[i:i + 4]) <= 2039:
            found.append((i, i + 4, "year", 7))
    chosen = []
    for item in sorted(found, key=lambda x: (x[0] - x[1], x[0])):
        if all(item[1] <= c[0] or item[0] >= c[1] for c in chosen):
            chosen.append(item)
    return sorted(chosen)


def pool_size(password):
    pool = 0
    for chars in (string.ascii_lowercase, string.ascii_uppercase, string.digits, string.punctuation + " "):
        if any(c in chars for c in password):
            pool += len(chars)
    if any(not c.isascii() for c in password):
        pool += 100
    return max(pool, 1)


def analyse(password):
    """Estimate strength in bits, counting predictable parts as cheap to guess."""
    patterns = find_patterns(password)
    covered = sum(end - start for start, end, _, _ in patterns)
    per_char = math.log2(pool_size(password))
    bits = (len(password) - covered) * per_char
    bits += sum(min(cost, (end - start) * per_char) for start, end, _, cost in patterns)
    level = next(name for limit, name in LEVELS if bits < limit)
    tips = [f"Contains a {reason} at position {start + 1}" for start, _, reason, _ in patterns]
    if len(password) < 14:
        tips.append("Use at least 14 characters. Length helps more than symbols")
    return {"length": len(password), "bits": round(bits, 1), "level": level, "tips": tips}


def count_in_response(suffix, body):
    for line in body.splitlines():
        found, _, count = line.partition(":")
        if found.strip().upper() == suffix:
            return int(count)
    return 0


def breach_count(password, opener=urllib.request.urlopen):
    """Ask Have I Been Pwned using only the first five characters of the SHA-1 hash."""
    digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    request = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{digest[:5]}",
        headers={"User-Agent": "passcheck", "Add-Padding": "true"})
    with opener(request, timeout=10) as response:
        return count_in_response(digest[5:], response.read().decode())


def generate(length):
    if length < 12:
        raise ValueError("Generated passwords must have at least 12 characters")
    chars = string.ascii_letters + string.digits + "-_.!@#%+="
    return "".join(secrets.choice(chars) for _ in range(length))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--breach", action="store_true", help="also check Have I Been Pwned (needs internet)")
    parser.add_argument("--generate", type=int, metavar="LENGTH", help="create a random password and exit")
    args = parser.parse_args(argv)
    if args.generate is not None:
        try:
            print(generate(args.generate))
        except ValueError as error:
            parser.error(str(error))
        return 0

    password = getpass.getpass("Password (hidden): ")
    if not password:
        print("No password entered.", file=sys.stderr)
        return 2
    result = analyse(password)
    print(f"\n{result['level']}: about {result['bits']} bits, {result['length']} characters")
    for tip in result["tips"]:
        print(f"  - {tip}")
    weak = result["bits"] < 60
    if args.breach:
        try:
            count = breach_count(password)
        except (urllib.error.URLError, TimeoutError) as error:
            print(f"Breach check failed: {error}", file=sys.stderr)
            return 2
        print(f"Found {count:,} times in known breaches. Do not use it." if count else "Not found in known breaches.")
        weak = weak or count > 0
    return 1 if weak else 0


if __name__ == "__main__":
    sys.exit(main())
