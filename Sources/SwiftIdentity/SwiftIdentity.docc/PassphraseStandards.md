# Passphrase standards

What NIST SP 800-63B-4 requires of a passphrase, and where each requirement lives here.

## Overview

The rules come from **NIST SP 800-63B-4, the July 2025 edition**, checked sentence by sentence
against the published PDF (SHA-256 `d9ab8957…0afd`) rather than recalled. Three things the design
had from memory turned out wrong when it was checked, and the corrections are why this article
is careful to quote:

- Normalization is **NFC**, not NFKC.
- At the failure ceiling the passphrase is **disabled until a new one is issued**; there's no
  unlock.
- NIST names **SP 800-132 password hashing, which is PBKDF2**, and prefers nothing memory-hard.

The requirements file the tests cite is `Tests/SwiftIdentityTests/Requirements/NIST-SP-800-63B-4.md`.
A test cites a row by starting its name with the row's ID, and a test fails if an implemented row
has no citing test.

## No composition rules, and every password manager welcome

§3.1.1.2 forbids composition rules: "Verifiers and CSPs SHALL NOT impose other composition rules
(e.g., requiring mixtures of different character types)". So ``PassphrasePolicy`` can't express
one, and whatever a password manager generates is accepted: every printing character, spaces,
any language, emoji. The motivating failure was a real site rejecting Apple Passwords' output
because it allow-listed "special characters".

What matters is **length**: at least 15 code points as the only factor, at least 8 when the
passphrase is always used with another factor, at most 256. Code points, not characters as a
person sees them: NIST says "each Unicode code point SHALL be counted as a single character".

## Normalization

"é" can arrive as one code point or two, and a password manager on one device and a keyboard on
another may disagree. ``PassphraseCanonicalization`` applies the process §3.1.1.2 names, UAX #15's
normalization for stabilized strings with NFC:

1. A code point unassigned in Unicode 15.0 is refused, so no later Unicode can change how an
   accepted passphrase normalizes.
2. Control characters are refused, never stripped.
3. NFC. Fullwidth letters and no-break spaces stay what they are: that's the difference between
   NFC and NFKC.

It's checked against all 19,074 cases of Unicode's conformance file and 20,000 seeded cases from
CPython, which together caught Foundation's one-step NFC failing to compose a Hangul syllable with
a trailing consonant.

New digests are written under `pbkdf2-sha512-c1`. Digests 0.7 to 0.14 wrote, `pbkdf2-sha256-c1`,
keep verifying, and so do the ones 0.6 wrote, `pbkdf2-sha256`, byte for byte;
``PassphraseVerifier/needsUpgrade(to:)`` says which to re-derive, and *Upgrading a stored digest
when its owner signs in*, below, is how they are.

## The hash, and its two floors

§3.1.1.2 asks for a scheme from SP 800-132, which is PBKDF2 over any approved hash. Nothing
outside this package fixes the hash, so new digests use SHA-512. Each PBKDF2 scheme has a
``RoundPolicy`` with two floors. The **write floor** is OWASP's figure for the hash, and nothing
new is stored below it. The **decode floor** is lower and doesn't move, so a digest stored before
the write floor rose still verifies and is marked for upgrade instead of refused.

| Scheme | Hash | Default rounds | Write floor | Decode floor | Written by |
|---|---|---|---|---|---|
| `pbkdf2-sha512-c1` | SHA-512, 64 bytes | 300,000 | 220,000 | 210,000 | The standard schemes, and the NIST, FIPS and PCI profiles |
| `pbkdf2-sha256-c1` | SHA-256, 32 bytes | 600,000 | 600,000 | 210,000 | Only a deployment that selects it; otherwise verified and marked for upgrade |
| `pbkdf2-sha256` | SHA-256, 32 bytes, raw secret | 600,000 | 600,000 | 210,000 | Nothing here; always marked for upgrade |

The SHA-512 default is above its floor because 220,000 rounds of SHA-512 took less time than
600,000 of SHA-256 on a processor with SHA-2 instructions (58 ms against 69 ms), and 300,000 took
79 ms: the default didn't get cheaper to guess against when the hash changed. A version before
0.15.0 can't read `pbkdf2-sha512-c1`, so moving back to one means reissuing those passphrases.

## Upgrading a stored digest when its owner signs in

A digest can only be re-derived from the passphrase, and the verifier holds the passphrase at one
moment: a successful sign-in. So that's when a digest under an older scheme, or below today's write
floor, is brought up to what the deployment writes, **if the host asks**. ``CredentialStore/resolve(_:)``
and ``CredentialStore/resolveVerifying(_:)`` never report and never write. A host calls
``CredentialStore/resolveVerifying(_:upgrading:)`` with a ``PassphraseUpgradeMode``:

- ``PassphraseUpgradeMode/report`` answers ``PassphraseUpgrade/needed(_:)`` and writes nothing. For a
  process that doesn't write the store: one whose file an operator's command owns, say.
- ``PassphraseUpgradeMode/rewrite(using:parameters:)`` also replaces the stored line, with a salt
  drawn from the caller's generator, under the scheme the store's ``PassphraseSchemes`` write. That
  is a pepper if the deployment writes one, and Argon2id only under a profile that chose it.

```swift
import SwiftIdentity

func signIn(subjectID: String, typed: String, store: any CredentialStore) async -> Subject? {
    var generator = SystemRandomNumberGenerator()
    let (resolution, _, upgrade) = await store.resolveVerifying(
        Passphrase(subjectID: subjectID, secret: typed), upgrading: .rewrite(using: &generator))
    switch upgrade {
    case .upgraded(let mark): print("\(mark.subjectID): \(mark.from) -> \(mark.to)")
    case .failed(let mark, let reason): print("\(mark.subjectID) stays on \(mark.from): \(reason)")
    case .notNeeded, .needed, .superseded, .busy, .unsupported: break
    }
    guard case .verified(let subject) = resolution else { return nil }
    return subject
}

var generator = SystemRandomNumberGenerator()
print(PassphraseUpgradeMode.rewrite(using: &generator).writes, PassphraseUpgradeMode.report.writes)
// true false
```

What holds, and is tested:

- **Only after the sign-in is verified.** A wrong passphrase changes nothing and does no extra work.
  Neither does a right one that is refused anyway (a revoked subject, an expired line, a second
  factor that failed in ``Authenticator/authenticate(_:upgrading:)``), because a refusal that took
  one derivation longer would say the passphrase was right.
- **An upgrade that isn't written never refuses a sign-in.** A read-only file, a write that fails:
  the answer is still `verified`, the old digest still stands, and the reason comes back as
  ``PassphraseUpgrade/failed(_:_:)``, which holds a subject ID, two scheme identifiers and the
  reason, and nothing secret.
- **A sign-in doesn't wait for the lock.** The upgrade tries it once. If an administrator or
  another sign-in holds it, the answer is ``PassphraseUpgrade/busy(_:)``: nothing went wrong, and
  the digest is upgraded at a later sign-in.
- **One line changes, atomically.** ``FileCredentialStore`` replaces only a line byte-equal to the
  one it verified against, under an exclusive lock, by a rename, after checking the result loads.
  A reader sees the old file or the new one. Of several sign-ins at once exactly one upgrades;
  the others answer `busy`, or ``PassphraseUpgrade/superseded(_:)`` if the line had already gone.
  ``IdentityDirectory`` takes the same lock for every change, waiting up to ten seconds for it.
- **One sign-in, one `verified` event.** A replacement is told to the audit separately, through
  ``IdentityAudit/recordUpgrade(_:)``, as a ``PassphraseUpgradeEvent``: the subject and the two
  scheme identifiers. An audit that doesn't implement it is told nothing more than before.
- **An upgrade restarts that subject's failed-attempt count, once.** The new digest has a fresh
  salt, and the throttle counts under a key derived from the salt, so the count begins again under
  a new key and the old ledger entry is orphaned. It happens only after a correct passphrase, which
  would have cleared the count anyway. A passphrase disabled at the ceiling can't be upgraded: it
  is refused unchecked.

**Before any process asks for a rewrite, every reader and every administration tool of that
verifiers file must be on 0.16.0 or later.** An upgraded line is `pbkdf2-sha512-c1` under the
standard schemes, and a version before 0.15.0 refuses the whole verifiers file when it meets that
identifier. A version before 0.16.0 changes the files without taking the lock, so an administrator
using one and an upgrade can erase each other's change. A reader on 0.15.0 can read an upgraded
file; the rule is 0.16.0 for everything so there is one version to check.

## Blocklists, with the reason

When a passphrase is chosen, it's compared, whole, against common passwords (SecLists' 10,000,
bundled), the subject's and service's names and their derivatives, and optionally a breach corpus
(``BreachedPasswordRange``, which sends only a 5-character hash prefix). NIST requires the reason
for a rejection to be given, so ``PassphrasePolicy/evaluate(_:context:)`` names every violation.
That's issuance; a sign-in refusal still says nothing.

```swift
import SwiftIdentity

let policy = PassphrasePolicy.nist80063B4
let violations = await policy.evaluate("password1", context: PolicyContext(subjectID: "ada", serviceName: "vault"))
// [.tooShort(minimum: 15, actual: 9), .blocklisted(.common)]
for violation in violations {
    print(policy.guidance.after(violation))
}
```

## Profiles

| Profile | Use | Derivation |
|---|---|---|
| ``PassphrasePolicy/nist80063B4`` | The default | PBKDF2-HMAC-SHA512, 300,000 rounds |
| ``PassphrasePolicy/fips`` | FIPS-approved algorithms only | PBKDF2-HMAC-SHA512, 300,000 rounds |
| ``PassphrasePolicy/owasp`` | OWASP's first choice; **not on NIST's list** | Argon2id, 19 MiB, 2 passes |
| ``PassphrasePolicy/pciDSS4`` | PCI deployments only; **not recommended under NIST** | PBKDF2-HMAC-SHA512, 300,000 rounds |

**On the pepper:** the NIST profile doesn't enable the keyed-hash step that §3.1.1.2 lists as a
SHOULD ("an additional iteration of a keyed hashing or encryption operation using a secret key
known only to the verifier"); turn it on by setting the profile's `schemes` to a
``PassphraseSchemes`` that writes `PepperedScheme(PBKDF2SHA512C1(), pepper: pepper)` and still
accepts the unpeppered schemes, as under *Optional: a pepper* below.

**On FIPS:** the profile uses only approved algorithms. That doesn't make a deployment FIPS
validated, which needs a CMVP-validated module in approved mode.

**On PCI:** PCI DSS 4.0.1 §8.3.6 requires 12 characters including a letter and a digit, which is a
composition rule. It's offered because PCI requires it, and only through that profile. Its
lockout and 90-day change rules are left to ``ThrottlePolicy`` and the deployment, against PCI's
own text.

**On Argon2id:** it's written here in pure Swift, and passed its gate before any profile could
select it: RFC 9106's vector and every intermediate word, then seeded differential runs against
OpenSSL, phc-winner-argon2 and argon2-swift, and a release build within 1.5× of the C reference.

## The failure ceiling

§3.2.2: no more than 100 consecutive failures per authenticator, "by disabling that
authenticator", which "SHALL be required to rebind". So a ``FailureThrottle`` with a persisted
``FileThrottleLedger`` backs off from the fifth failure and disables at the hundredth. Issuing a
new passphrase rebinds it, because the throttle key is derived from the passphrase's salt. Each
attempt is counted before it's checked, so a burst of guesses at 99 failures verifies exactly one.
Authenticators presented together are disabled together. Across hosts, ``ThrottleLedgerService``
shares the count.

The trade is stated, not hidden: anyone who knows a subject ID can disable that subject's
passphrase with 100 slowed guesses. The backoff makes that take a long time, and the audit trail's
`throttled` outcome makes it visible.

## Optional: a pepper

``PepperedScheme`` adds §3.1.1.2's keyed pass, with a ``Pepper`` kept in its own file, so a copy
of the verifiers file alone is useless to a guesser. It's not hardware-protected here; NIST
recommends that it be, where a deployment can.
