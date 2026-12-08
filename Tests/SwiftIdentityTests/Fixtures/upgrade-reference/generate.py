#!/usr/bin/env python3
"""Stored passphrase digests, and what each must become when upgraded, from outside the package.

The upgrade-on-sign-in tests need two kinds of known answer that the code under test must not
supply: digests in forms the package no longer writes (the 0.6.x `pbkdf2-sha256`, and round counts
below today's write floors), and the exact line an upgrade must write for a given passphrase, salt
and target scheme. Both come from here: PBKDF2 from Python's `hashlib.pbkdf2_hmac`, the pepper's
keyed pass from `hmac`, and Argon2id from OpenSSL's `openssl kdf` (3.2 or later).

The stored form is `<scheme>$<parameters>$<salt>$<digest>`, salt and digest base64url without
padding. What is derived is `<subject id>|<secret>` as UTF-8, the secret NFC-normalized first for
every scheme but the 0.6.x one. A peppered scheme is HMAC-SHA-256 under the pepper over the base
scheme's output, and its identifier ends `+p` and the first 8 bytes of SHA-256 of the pepper in hex.

Every secret, salt and pepper below was made up for this file and guards nothing. The two
passphrases SwiftIdentity 0.14.0 generated are read from `../identity-0.14.0/`.

Run from anywhere, in isolated mode; rerunning reproduces `reference.json` byte for byte:

    python3 -I Tests/SwiftIdentityTests/Fixtures/upgrade-reference/generate.py
"""

import base64
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE_014 = os.path.join(os.path.dirname(HERE), "identity-0.14.0")
OUT = os.path.join(HERE, "reference.json")

# The salt every expected upgrade is derived with. The tests hand the same bytes to the upgrade.
UPGRADE_SALT = bytes(range(0xA0, 0xB0))
PEPPER = bytes(range(0x10, 0x30))
RETIRED_PEPPER = bytes(range(0x50, 0x70))
ARGON2_PARAMETERS = "m=19456,t=2,p=1"


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def material(subject, secret, canonical=True):
    if canonical:
        secret = unicodedata.normalize("NFC", secret)
    return (subject + "|").encode("utf-8") + secret.encode("utf-8")


def pbkdf2(hash_name, length, subject, secret, salt, rounds, canonical=True):
    return hashlib.pbkdf2_hmac(hash_name, material(subject, secret, canonical), salt, rounds, length)


def argon2id(subject, secret, salt):
    openssl = shutil.which("openssl")
    if openssl is None:
        sys.exit("openssl 3.2 or later is needed for the Argon2id answers")
    done = subprocess.run(
        [openssl, "kdf", "-keylen", "32", "-binary",
         "-kdfopt", "hexpass:" + material(subject, secret).hex(), "-kdfopt", "hexsalt:" + salt.hex(),
         "-kdfopt", "iter:2", "-kdfopt", "memcost:19456", "-kdfopt", "lanes:1", "ARGON2ID"],
        check=True, capture_output=True)
    if len(done.stdout) != 32:
        sys.exit("openssl did not return a 32-byte Argon2id tag")
    return done.stdout


def fingerprint(pepper):
    return hashlib.sha256(pepper).digest()[:8].hex()


def peppered(pepper, inner):
    return hmac.new(pepper, inner, hashlib.sha256).digest()


def line(scheme, parameters, salt, digest):
    return "%s$%s$%s$%s" % (scheme, parameters, b64(salt), b64(digest))


def upgraded(subject, secret):
    """What an upgrade with UPGRADE_SALT must store for each target a test uses."""
    sha512 = pbkdf2("sha512", 64, subject, secret, UPGRADE_SALT, 300000)
    return {
        "pbkdf2-sha512-c1": line("pbkdf2-sha512-c1", "300000", UPGRADE_SALT, sha512),
        "pbkdf2-sha512-c1+pepper": line(
            "pbkdf2-sha512-c1+p" + fingerprint(PEPPER), "300000", UPGRADE_SALT, peppered(PEPPER, sha512)),
        "argon2id-c1": line("argon2id-c1", ARGON2_PARAMETERS, UPGRADE_SALT, argon2id(subject, secret, UPGRADE_SALT)),
    }


def fixture_014(subject):
    with open(os.path.join(FIXTURE_014, subject + "-passphrase.txt"), encoding="utf-8") as handle:
        secret = handle.read()
    with open(os.path.join(FIXTURE_014, "verifiers"), encoding="utf-8") as handle:
        for raw in handle:
            fields = raw.split()
            if len(fields) >= 3 and fields[0] == subject and fields[1] == "passphrase":
                return secret, fields[2]
    sys.exit("no passphrase line for " + subject)


def main():
    subjects = {}

    for subject in ("ada", "lin"):
        secret, stored = fixture_014(subject)
        scheme, rounds, salt, digest = stored.split("$")
        pad = lambda text: text + "=" * (-len(text) % 4)
        again = pbkdf2("sha256", 32, subject, secret, base64.urlsafe_b64decode(pad(salt)), int(rounds))
        if scheme != "pbkdf2-sha256-c1" or b64(again) != digest:
            sys.exit("the 0.14.0 fixture's line for %s is not what hashlib derives" % subject)
        subjects[subject] = {"secret": secret, "stored": stored, "upgraded": upgraded(subject, secret)}

    def add(subject, secret, stored):
        subjects[subject] = {"secret": secret, "stored": stored, "upgraded": upgraded(subject, secret)}

    # The 0.6.x form: the raw secret, no canonicalization. The secret has a precomposed "é".
    secret = "café correct horse battery"
    salt = bytes(range(0x01, 0x11))
    add("legacy", secret, line(
        "pbkdf2-sha256", "600000", salt, pbkdf2("sha256", 32, "legacy", secret, salt, 600000, canonical=False)))

    # Below today's write floors, at or above the decode floor: still read, no longer written.
    secret = "below the sha256 write floor"
    salt = bytes(range(0x11, 0x21))
    add("floor256", secret, line(
        "pbkdf2-sha256-c1", "250000", salt, pbkdf2("sha256", 32, "floor256", secret, salt, 250000)))

    secret = "below the sha512 write floor"
    salt = bytes(range(0x21, 0x31))
    add("floor512", secret, line(
        "pbkdf2-sha512-c1", "210000", salt, pbkdf2("sha512", 64, "floor512", secret, salt, 210000)))

    # Already what the standard schemes write.
    secret = "already current, nothing to do"
    salt = bytes(range(0x31, 0x41))
    add("current", secret, line(
        "pbkdf2-sha512-c1", "300000", salt, pbkdf2("sha512", 64, "current", secret, salt, 300000)))

    # Under the pepper, on the older base scheme.
    secret = "peppered on the older base"
    salt = bytes(range(0x41, 0x51))
    add("peppered", secret, line(
        "pbkdf2-sha256-c1+p" + fingerprint(PEPPER), "600000", salt,
        peppered(PEPPER, pbkdf2("sha256", 32, "peppered", secret, salt, 600000))))

    # Under a pepper that has since been retired, on the current base scheme.
    secret = "under the retired pepper"
    salt = bytes(range(0x51, 0x61))
    add("retired", secret, line(
        "pbkdf2-sha512-c1+p" + fingerprint(RETIRED_PEPPER), "300000", salt,
        peppered(RETIRED_PEPPER, pbkdf2("sha512", 64, "retired", secret, salt, 300000))))

    # Argon2id at the opt-in profile's cost.
    secret = "argon2id at the profile's cost"
    salt = bytes(range(0x61, 0x71))
    add("argon", secret, line("argon2id-c1", ARGON2_PARAMETERS, salt, argon2id("argon", secret, salt)))

    document = {
        "upgradeSalt": UPGRADE_SALT.hex(),
        "pepper": PEPPER.hex(),
        "retiredPepper": RETIRED_PEPPER.hex(),
        "argon2Parameters": ARGON2_PARAMETERS,
        "subjects": subjects,
    }
    with open(OUT, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True, ensure_ascii=True)
        handle.write("\n")
    print("wrote", OUT, "with", len(subjects), "subjects")


if __name__ == "__main__":
    main()
