# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-11

0.16.0 promoted. **No change in behaviour, and the public API is the 0.16.0 API with one removal (below).** What is new is the promise:
the public API and the stored formats are stable for all of 1.x, written down in the DocC article *Compatibility and upgrading*, and
recorded as a list of every public symbol, so a change to it is a deliberate edit.

### Removed
- `Hex` is no longer public. It was a one-function formatting helper that was public by accident (a byte as two lowercase hexadecimal
  characters); nothing outside this package used it. The only source-breaking change from 0.16.0.

### Added
- The compatibility promise: what is stable, what is not, and what needs a minor or a major. The three storage rules from the
  releases before this one: read before writing, rewriting stays opt-in, and the unknown is refused.
- `FormatCompatibilityTests`, with a directory 0.16.0 wrote as a fixture: every credential in it verifies, a 1.x administrator can change
  it, an unknown scheme refuses the file, an unknown ledger version is malformed, the lock file is empty and owner-only, and the open
  enums and redaction are pinned. 578 tests (9 new).

### Rolling back
Rolling back to 0.16.0 is safe. Rolling back below 0.15.0 is not once a `pbkdf2-sha512-c1` digest is stored, and a rewrite should not be
turned on until every reader and administration tool is on 0.16.0 or later (every 1.x is). Both are unchanged from 0.16.0.

## [0.16.0] - 2026-12-08

A stored passphrase digest can now be brought up to the scheme the deployment writes when its
owner signs in. **Opt-in, per call:** no existing sign-in call reports or writes anything it didn't
before. Additive, with one change to what administration leaves on disk (under Changed); the minor
version carries it because it is new public API.

### Read this before turning it on
- **Before any process asks for a rewrite, every reader and every administration tool of that
  verifiers file MUST be on 0.16.0 or later.** Two separate hazards:
  - *Readers.* An upgraded digest is under the scheme the deployment writes, `pbkdf2-sha512-c1`
    by default. A version before 0.15.0 doesn't know that identifier and refuses the **whole
    verifiers file** at startup, not only the upgraded line. Once a digest has been upgraded there
    is no way back to such a version short of reissuing that passphrase. A reader on 0.15.0 can
    read the result; the rule is still 0.16.0 for everything, so there is one version to check.
  - *Administration tools.* A rewrite makes the signing-in process a second writer of the
    verifiers file. From this version `IdentityDirectory` takes the lock the upgrade takes. A tool
    built on 0.15.0 or earlier takes no lock, so its change and an upgrade can erase each other. An
    upgrade re-checks the file just before it writes and gives way to a change made without the
    lock, which narrows that overlap and does not close it.
- **An upgrade restarts that subject's failed-attempt count, once.** The upgraded digest has a
  fresh salt, and the throttle counts under a key derived from the salt. So the count begins again
  under a new key and the old ledger entry is left behind, orphaned. This happens only after a
  correct passphrase, which would have cleared the count anyway. A passphrase disabled at the
  ceiling is refused before it is checked, so it can't be upgraded.

### Added
- **`CredentialStore.resolveVerifying(_:upgrading:)`**, a requirement with a default. It resolves
  exactly as `resolveVerifying(_:)` does and returns a third value, a `PassphraseUpgrade`. The
  default answers `.unsupported`, so a store written before this version compiles and behaves
  unchanged.
- **`PassphraseUpgradeMode`**: `.report` (say whether the digest verified against needs upgrading;
  write nothing) or `.rewrite(using:parameters:)` (also replace it). A rewrite's salt is drawn from
  the caller's generator, as everywhere else in this package, before the outcome is known. One mode
  per sign-in. `replacement(for:under:)` derives the replacing verifier, for a store implementing
  the requirement. `isFollowUp` marks the second presentation of a credential within one sign-in.
- **`PassphraseUpgrade`**: `notNeeded`, `needed`, `upgraded`, `superseded`, `busy`, `failed` or
  `unsupported`, with a `Mark` (subject ID, the stored scheme's identifier, the written scheme's
  identifier) and, for `failed`, a `Failure`. All of it may be logged: there is no passphrase, salt
  or digest in it, and a mode's descriptions don't print its salt.
- **`FileCredentialStore` and `ReloadingCredentialStore` implement it.** With `.rewrite`, after a
  verification that succeeded, the replacement is derived from the passphrase just presented under
  the scheme the store's `PassphraseSchemes` write, at the mode's cost or the scheme's default,
  with the mode's fresh salt. It replaces only a line byte-equal to the one verified against, under
  an exclusive lock on `verifiers.lock` in the directory (`FileCredentialStore.lockFile`), by an
  atomic rename, after the result has been shown to load. Every other byte of the file is kept.
  **The lock is tried once and never waited for**: if an administrator or another sign-in holds
  it, the sign-in succeeds and the answer is `.busy(mark)`, which is not a failure; a later sign-in
  upgrades. The reloading store looks at the files at once after an upgrade, so the next sign-in is
  verified against the new line. The plain file store reads its files once: until it is rebuilt it
  answers `superseded` for an upgraded subject and writes nothing more.
- **`IdentityAudit.recordUpgrade(_:)` and `PassphraseUpgradeEvent`**, a requirement with a default
  that records nothing. A store tells its audit of a replacement once, after the sign-in's own
  `verified` event: the subject ID, the two scheme identifiers and the time. It is not a new
  `IdentityEvent.Outcome`, so no existing audit has a case to add. Nothing is recorded for an
  upgrade that was only reported, found the store busy, or failed.
- **`Authenticator.authenticate(_:upgrading:)`**, for sign-ins with several factors. It asks its
  stores to report, and has a digest rewritten only after every credential verified and they agree
  on the subject. The store verifies the passphrase a second time for that, so it never writes for
  something it didn't itself just verify, and **the sign-in is still one `verified` event per
  credential in the audit**, followed by the upgrade event.
- **`PassphraseScheme.defaultParameters`**, a requirement with a default (the round policy's default
  rounds, or nil): the cost a new digest gets when none is named. `Argon2idC1` answers OWASP's
  minimum, `m=19456,t=2,p=1`, and `PepperedScheme` its base's.
- **Conformance.** `ConformanceSuite` gains the capability `passphraseUpgrade`, the fixture
  `Fixtures.PassphraseUpgrades` (made with the caller's generator) and four requirements. One
  applies to every store: asking about an upgrade never changes who a credential resolves to. Three
  apply to a store claiming the capability: an outdated digest is reported and reporting writes
  nothing; a wrong passphrase upgrades nothing; an upgraded passphrase verifies under the scheme
  written and is no longer reported. **The capability is not in `Capabilities.all`**, so a store
  that passed before passes unchanged, with the three reported as not claimed. `Requirement` is a
  public `CaseIterable` enum and has four more cases.

### Changed
- **`IdentityDirectory` takes the directory's lock for every change, and a directory now contains
  `verifiers.lock` after the first administrative write.** Each of `create`, `add`, `adopt`,
  `addKey`, `issuePassphrase`, `setStatus`, `revoke`, `revokeKey` and `removeKey` holds an exclusive
  `flock` on that file from before the files are read until after they are replaced, making it
  (owner-only, empty) if it is absent. A change waits up to ten seconds for the lock and is
  otherwise refused with `files(.unreadable(_:))` naming the lock file, having written nothing.
  Listing takes no lock. **What a caller can see:** one more file in the directory, which
  `FileCredentialStore` and older readers ignore. Code or a test that asserts the directory's exact
  contents needs `verifiers.lock` added; this package's own such test was updated for it.

### What is guaranteed, and how each part is tested
- **Only after a successful sign-in.** A wrong passphrase leaves the file byte for byte and stamp
  for stamp as it was, takes no lock and derives nothing more. So does a right passphrase that is
  refused anyway: a revoked or honeypot subject, an expired line, an attempt the throttle refused,
  or, through `Authenticator`, a second factor that failed or named someone else.
- **An upgrade that isn't written never refuses a sign-in.** A read-only directory, a verifiers
  file marked read-only, files a service reads under its own rule (group-readable), a write that
  fails, files that would not load: each is `verified` with `.failed(mark, reason)`. A held lock is
  `verified` with `.busy(mark)`. In every case the old digest is still stored and still verifies.
- **Concurrency.** Of several sign-ins for one subject at once, in one process or three, every one
  succeeds, exactly one answers `upgraded`, and each of the others answers `busy` or `superseded`;
  one current digest is left. A reader opening the files throughout never sees a torn file. A
  passphrase reissued behind a store that hasn't reloaded is not overwritten. An upgrade stopped
  between its read and its write keeps an administrator out, in a directory nothing had locked
  before; an administrator holding the lock makes an upgrade `busy`; an administrator adding keys
  while sign-ins upgrade loses nothing on either side.
- **The audit, exactly.** A plain sign-in: `verified`. One that upgrades: `verified`, then the
  upgrade event. One that finds the store busy, or whose upgrade fails, or that only reports:
  `verified`. A wrong passphrase: `unknown`. The same through `Authenticator`, with one `verified`
  per credential.
- **The target is the host's policy.** Under a `PepperedScheme` the replacement is peppered with
  that pepper, from an unpeppered digest or from an older base scheme under the same pepper. During
  a rotation a digest under the retired pepper moves to the new one while both are listed; under a
  pepper that is no longer listed the file fails closed at startup, as before. Under
  `PassphrasePolicy.owasp` a PBKDF2 digest becomes Argon2id; under the standard schemes nothing
  does; an Argon2id digest moves to PBKDF2 only for a deployment that lists Argon2id and writes
  PBKDF2.
- **Timing.** On a wrong passphrase the new call runs the code the old one runs, then one `guard`.
  The tests count derivations with a scheme that counts: one for a wrong passphrase, one for a right
  one that is current, two for the sign-in that upgrades. Measured once in a release build on one
  arm64 machine, 25 runs each, a wrong passphrase took a median of 102 ms through `resolveVerifying(_:)`
  and 104 ms through `resolveVerifying(_:upgrading:)` against a 0.14.0 digest, and 119 ms and 118 ms
  against a current one; the sign-in that upgraded took 274 ms, once. (Measured before the lock
  became try-once, which removes a wait and adds none.) What an upgrade does change for someone
  timing *failed* attempts is the cost of the stored scheme, which says the subject has signed in
  since, and nothing about the secret.

### Limitations, stated
- **Nothing upgrades unless a host asks.** Existing digests stay as they are until a host calls
  `resolveVerifying(_:upgrading:)` with a rewriting mode at its sign-in.
- **The plain `FileCredentialStore` doesn't see its own write.** It answers `superseded` for an
  upgraded subject, at the cost of one unlocked file read per such sign-in, until it is rebuilt.
  A service that upgrades should use `ReloadingCredentialStore`.
- **A cost above the write floor is not marked.** `needsUpgrade(to:)` compares against the scheme's
  write floor, so a deployment that writes more rounds than the default doesn't see its own older
  digests reported.
- **A passphrase the written scheme can't canonicalize** (a 0.6.x secret holding a control
  character) signs in and is reported as `.failed(_, .notCanonicalizable)` every time. Its owner
  needs a new passphrase.
- **One mode carries one salt.** A set of credentials holding two passphrases that both need
  upgrading would salt both replacements alike.

### Editorial
- Names of applications and packages that are not public dependencies of this one were replaced by
  neutral descriptions ("a host application", "an OAuth server built on this package", "a passkey
  package", "a Keychain wrapper") in this file's earlier entries, in three documentation comments
  and in one article. No meaning changed, and no earlier release was altered.

### Tests
- 569 tests (69 new; one existing assertion changed, for `verifiers.lock`). The stored digests are
  not the code under test's: a directory SwiftIdentity 0.14.0 wrote
  (`Tests/SwiftIdentityTests/Fixtures/identity-0.14.0/`, from a scratch package pinned to
  `exact: "0.14.0"`), and the 0.6.x form, round counts below today's write floors, peppered and
  Argon2id lines from `Fixtures/upgrade-reference/generate.py` (Python's `hashlib` and `hmac`, and
  `openssl kdf` for Argon2id). The same script computes the exact line each upgrade must write for
  a fixed salt, so the expected file is known byte for byte before the code runs. Six stores
  broken in one way each show that the new conformance requirements catch that way.

## [0.15.0] - 2026-12-08

New passphrase digests are PBKDF2-HMAC-SHA512, and the round floor is now two: one for writing,
one for reading. Every digest already stored still verifies. **Breaking in two places**, both
below; the minor version carries them because this package is pre-1.0, as 0.13.0's did.

### Added
- **`PBKDF2SHA512C1`, `pbkdf2-sha512-c1`**: PBKDF2-HMAC-SHA512 over the canonical secret, a 64-byte
  digest under the same 128-bit salt. SP 800-132 approves PBKDF2 over any approved hash and no
  outside protocol fixes SHA-256 here, so new digests use SHA-512.
- **`RoundPolicy`** and `PassphraseScheme.roundPolicy` (nil by default, so a scheme from outside
  the package is unaffected): a round-counted scheme's default rounds, its **write floor** and its
  **decode floor**. `PepperedScheme` forwards its base's.
- **`PassphraseVerifier.writeRoundFloor`**: the write floor of the scheme the standard set writes
  (220,000).
- **`cryptography-inventory.json`.** Records the three uses the `crypto-algorithm` checker reports, each with an owner and a review date (2027-06-08). One is fixed from outside: SHA-1 in `BreachedPasswordRange.swift`, because the Pwned Passwords range protocol offers SHA-1 and NTLM and nothing else. One is partly fixed: HMAC-SHA-1 in `OneTimeCode.swift` is what RFC 4226 defines, RFC 6238 section 1.2 also permits HMAC-SHA-256 and HMAC-SHA-512, and HMAC-SHA-1 as the default is this package's choice for authenticator compatibility, which the entry records as only partly verified. The third is not fixed at all: PBKDF2 in `PassphraseScheme.swift`, over SHA-512 for new digests and over SHA-256 to verify the ones earlier versions stored, following the recommendation (a SHOULD) in NIST SP 800-63B-4 section 3.1.1.2; the entry says that no third party dictates it and which parts are the package's own numbers. Each entry now quotes the document and section it relies on and separates what the source requires from what it defaults to and from what was chosen here. Argon2id stays opt-in.

### Changed
- **`PassphraseSchemes.standard` and the NIST, FIPS and PCI profiles write `pbkdf2-sha512-c1`**, at
  300,000 rounds. `pbkdf2-sha256-c1` and the 0.6.x `pbkdf2-sha256` stay accepted, so nothing stops
  verifying, and `needsUpgrade(to:)` is true for each of them. The OWASP profile still writes
  Argon2id at m=19456, t=2, p=1; it now also accepts `pbkdf2-sha512-c1`, so a digest the NIST
  profile wrote keeps verifying under it.
- **Two floors where there was one.** Nothing is written below OWASP's figure for the hash, and
  everything that could be read before still is:

  | Scheme | Default rounds | Write floor | Decode floor |
  |---|---|---|---|
  | `pbkdf2-sha512-c1` | 300,000 | 220,000 | 210,000 |
  | `pbkdf2-sha256-c1`, `pbkdf2-sha256` | 600,000 | 600,000 | 210,000 |

  A stored digest between the two floors verifies and is marked by `needsUpgrade(to:)`.
  `PassphraseVerifier.roundFloor` keeps its value, 210,000, and now means the decode floor only.
- **Why 300,000.** OWASP pairs 220,000 rounds of SHA-512 with 600,000 of SHA-256. Measured with
  OpenSSL 4.1.0 on arm64 with SHA-2 instructions, 220,000 of SHA-512 took 58 ms against 69 ms for
  600,000 of SHA-256, so the floor as the default would have made a guess cheaper to check than
  before. 300,000 took 79 ms.
- `PassphraseVerifier.defaultRounds` is 300,000 (was 600,000): it is the default for what the
  standard set writes. `PassphraseVerifier(for:using:rounds:scheme:)` takes `rounds: Int? = nil`
  and uses the scheme's own default, so naming `scheme: PBKDF2SHA256C1()` alone still gets 600,000.
- `IdentityDirectory.issuePassphrase` writes `pbkdf2-sha512-c1`, and its
  `AdministrationFailure.roundsBelowFloor` carries the write floor, 220,000.
- *Passphrase standards* says that the NIST profile doesn't enable the keyed-hash (pepper) step
  SP 800-63B-4 §3.1.1.2 lists as a SHOULD, and how to turn it on. The pepper itself and the
  one-time-code default are unchanged.

### Breaking
- **A round count below the write floor is refused on write** with
  `PassphraseVerifier.Failure.roundsBelowFloor(requested:floor:)`: 210,000 to 599,999 for the
  SHA-256 schemes, 210,000 to 219,999 for SHA-512. Before, 210,000 was enough. This is what a
  caller writing at `PassphraseVerifier.roundFloor` now gets, test fixtures included: write at
  `PassphraseVerifier.writeRoundFloor`, or name no round count.
- **Versions before 0.15.0 can't read `pbkdf2-sha512-c1`.** They fail closed on the identifier:
  `PassphraseVerifier(encoded:)` returns nil and `FileCredentialStore` refuses the file at startup.
  Once a deployment has written a digest under this version, going back means reissuing that
  passphrase. Deploy every reader of a verifiers file before any writer.
- `PassphraseVerifier.defaultRounds` changed value, and a test that asserts on the stored prefix
  `pbkdf2-sha256-c1$` or on that algorithm name from `resolveVerifying` sees `pbkdf2-sha512-c1`.

### Not done here
- **Nothing in this package re-derives a marked digest.** `needsUpgrade(to:)` reports; the host
  that holds the passphrase at a successful sign-in is the one that can write the new digest, and
  it has to call it. Until a host does, `pbkdf2-sha256-c1` digests stay as they are and keep
  verifying.
- The pepper stays opt-in and the one-time-code default stays HMAC-SHA-1.

### Tests
- 500 tests (28 new). The PBKDF2-HMAC-SHA512 known answers at 210,000, 220,000 and 300,000 rounds,
  and the SHA-256 ones at 210,000, 250,000 and 600,000, are Python's `hashlib.pbkdf2_hmac` (CPython
  3 on OpenSSL 4.1.0); the SHA-512 ones were reproduced with `openssl kdf`. None came from the code
  under test. Digests below a write floor are tested as stored values from that other
  implementation, since this version won't derive them afresh.

## [0.14.0] - 2026-12-07

### Added
- **`FileCredentialStore(subjects:verifiers:directory:…)`**: the store built from the two files' text, read by
  a caller that has already decided the files can be trusted. The file initializer still refuses a file
  anyone but its owner can read; a service run as its own OS user, reading files its administrator owns and
  lets the service's group read, checks them by its own rule and passes their text. Parsing, refusals and
  answers are the file store's: the file initializer now reads and delegates to it. 472 tests (3 new).

## [0.13.2] - 2026-12-03

### Changed
- **`SwiftSecureFileStore` floor raised to 1.0.0** (from 0.1.0): that package's Phase B — migrating every
  consumer it was designed for, `SecureIdentityFiles` among them — is complete, and 1.0.0 is a stability
  declaration over 0.1.1 with no API change. All 469 tests pass unchanged.

## [0.13.1] - 2026-12-03

### Changed
- **`SecureIdentityFiles` is now a thin wrapper over `SwiftSecureFileStore`** (new dependency, `from: "0.1.0"`), Phase B of that package's own design proposal: the owner-only/no-symlink/atomic-replace rules it enforces are implemented once, shared with every other secure file store in the portfolio, instead of reimplemented here. `Stamp` and `Failure` keep their existing names and cases — mapped internally from `FileStamp`/`FileStoreError` — so no caller's code changes. All 469 existing tests pass unchanged, which is also the mutation check: every refusal case `Failure` names is already asserted directly against this type.

## [0.13.0] — 2026-12-01

Per-key metadata, a revocation that is a mark rather than a deletion, and last-used data kept off the authentication path. **Additive and backward compatible for files:** a 0.12.0 directory loads unchanged and its keys list with empty metadata, and a file written by 0.13.0 still loads in an older reader (see "Older readers").

### Added
- **Key metadata on the `verifiers` line.** An optional fifth field of `name=value` pairs, values percent-encoded, so a line is still whitespace-separated fields: `created`, `by` (a subject and an optional credential or passkey id), `label`, `class`, `rotatedFrom`, and the revocation mark. A reader ignores names it does not know; a value it knows and cannot read is a startup-fatal `malformed`, like any bad line. Written for bearer keys.
- **`KeyDetails`** (`createdBy: KeyActor?`, `label`, `keyClass`, `rotatedFrom`), taken by `IdentityDirectory.addKey(for:expires:details:using:)` and by `SubjectSpec(keyDetails:)` for `create`, `add` and `adopt`. `createdAt` is always recorded for a new key, from the new `IdentityDirectory.init(now:)` clock. A label is 1 to 80 characters with no control characters, and is refused if it contains the key being adopted or a 32-character run that looks like a key or a digest; a class is 1 to 64 name characters; `rotatedFrom` is 8 to 64 lowercase hexadecimal characters.
- **`KeyMetadata`** and **`IdentityDirectory.keyMetadata()` / `keyMetadata(for:)`**: id (the digest prefix), subject, createdAt, createdBy, label, keyClass, rotatedFrom, status, revokedAt, revokedBy, expiresAt, lastUsedAt, lastUsedFrom, useCount. Never the key or the whole digest, in the type or in any description. `KeyListing` gains `metadata`, so `list()` shows the same.
- **`KeyUsageRecorder`** (actor): last-used time, last source address and use count, **counted in memory** on the authentication path and written to a new owner-only `keyusage` file by `flush()`, by the first request after `flushInterval` (60 s), or by the timer of `startAutoFlush()`. A **change of source address** is written promptly, but at most once per `promptSpacing` (5 s), so an address that flips on every request cannot force a write per request. Writes are atomic (a temporary file, flushed, renamed), hold digests and never a key, and a failed write keeps the data and is retried at the next interval. **A crash can lose up to a minute of this data.** It is advisory: a damaged or missing file restarts the counts and never stops authentication. Clock, interval and the write are injectable.
- `FileCredentialStore.resolve(_:from:)` and `resolveVerifying(_:from:)`, and the same on `ReloadingCredentialStore`, take the peer address. `FileCredentialStore.init` and `ReloadingCredentialStore.init` take `usage:`, and a reloading store hands the same recorder to every store it rebuilds. Existing calls are unchanged.
- `IdentityDirectory.removeKey(digestPrefix:)`: the explicit deletion path.
- `AdministrationFailure.invalidMetadata(String)`: names the field (`label`, `class`, `createdBy`, `rotatedFrom`, `revokedBy`), never the value. **A new case on a public enum:** a package that switches exhaustively over `AdministrationFailure` needs a case for it, as with 0.12.0's `roundsBelowFloor`.

### Changed
- **`IdentityDirectory.revokeKey(digestPrefix:by:)` now marks the key revoked instead of deleting its line.** Authentication is unchanged: a revoked key is refused as unknown (`.refused(.unknown)`) at once, and a `ReloadingCredentialStore` notices at its next look. What changes for a caller: the key **stays in `list()` and in the files**, with `status == .revoked`, `revokedAt` and `revokedBy`; revoking the same prefix again **succeeds** (keeping the first mark) where it used to throw `keyNotFound`; and a count of a subject's keys now includes revoked ones. A caller that needs the old deletion calls `removeKey(digestPrefix:)`. A prefix naming a passphrase or one-time-code line is still removed, because marks belong to bearer keys.
- `IdentityDirectory.init` gains `now:` (defaulted).

### Older readers
A revoked key's expiry field is moved to the revocation time when it was later (the original is kept in the mark and reported as `expiresAt`), so a 0.12.0 or 0.11.0 reader, which ignores the mark, still refuses the key as expired. 0.13.0's `FileCredentialStore` leaves a marked key out of its records entirely.

### Linux
No Darwin-only API: `ISO8601DateFormatter`, `Task.sleep(for:)`, and the `os` logger behind `#if canImport(os)`; file work goes through `SecureIdentityFiles`, which already handles Glibc.

### Tests
- 34 new (`KeyMetadataTests`, `KeyUsageTests`). Mutants killed: flushing on every request (the no-write-per-request, one-write-per-address and unchanged-file-stamp tests fail), and a revoked key left in the store's records (the existing `revokeKey` test and four new ones fail).

## [0.12.0] — 2026-11-24

### Added
- **`IdentityDirectory.issuePassphrase(for:rounds:using:)`: the directory can now issue a passphrase.** Until now it could verify one (`FileCredentialStore`) but not make one: `IdentityDirectory` minted bearer keys only, so the only way to create a passphrase credential was to write the verifier line by hand in the store's format. It generates a secret (256 random bits as base64url), hashes it with PBKDF2-SHA256 under `rounds` (at least `PassphraseVerifier.roundFloor`, `defaultRounds` by default) and writes only the verifier. A new subject, or a directory with no identity files yet, is created with this one passphrase and **no bearer key**; an existing subject's passphrase is **replaced** (the old secret stops working, every other line in both files is left as it was); a **revoked subject is not revived**. Replacing also lifts a disabled passphrase: the throttle's key is derived from the verifier's salt, so a new passphrase is a new binding and the failure count starts again. A separate process can run it against the directory a running server reads, and a `ReloadingCredentialStore` picks it up. The secret comes back once in an `IssuedPassphrase`, which does not print it in either description. For the owner-secret approver of an OAuth server built on this package ("`enroll --secret`"). 10 tests; two mutants killed (the old line kept; the cost floor dropped).
- `AdministrationFailure.roundsBelowFloor(Int)`: a passphrase asked for under the cost floor (the value is the floor). **A new case on a public enum:** a package that switches exhaustively over `AdministrationFailure` needs a case for it.

## [0.11.0] — 2026-11-23

### Changed
- **swift-crypto minimum is now 5.1.2** (`from: "5.1.2"`; was `from: "3.0.0"`, which allowed only 3.x). A crypto release is usually a security fix, so the owner's rule is to stay current, and 5.1.2 is the newest release. **A package that depends on SwiftIdentity 0.11.0 must itself allow swift-crypto 5.1.2 or later.** No source change; the 425 tests pass on 5.1.2.

## [0.10.0] — 2026-11-11

Closes the gaps between 0.9.0's `ReloadingCredentialStore` and what a consumer that throttles and holds sessions needs. Design record: `project/plans/proposals/ReloadingCredentialStore.md`. Additive: every 0.9.0 call site compiles and behaves as before.

### Added
- `ReloadingCredentialStore.init` takes `throttle`, `sealingKey` and `schemes` and passes them to every store it rebuilds. The same `FailureThrottle` goes into each, so **failure counts survive a swap**; before this, adopting the type meant giving up throttling.
- `ReloadingCredentialStore.subject(id:)`: synchronous (nonisolated), for consumers with a synchronous closure. It does the same interval check `resolve` does, so a revocation reaches a held session at the next check with nothing resolving.
- `ReloadingCredentialStore` conforms to `ThrottlingCredentialStore` (`throttleKey(for:)`) and forwards `resolveVerifying(_:)`, so the algorithm is no longer dropped.

### Changed
- A parse that fails on a changed pair is tried once more before it is reported as a refusal (a reader can catch a file mid-write). Refusals still reach `onReload` once per change of the files; the reasoning is in the type's documentation. No `IdentityAudit` event was added: `IdentityEvent.Outcome` is `CaseIterable` and consumers map every case, so a new case would change what 0.9.0 callers see.
- `FileCredentialStore`'s documentation points to `ReloadingCredentialStore` where it says the files are read once.
- The state a look reads and a swap writes now lives behind one lock rather than in the actor, so the synchronous lookups and `resolve` see one whole generation.

### Tests
- 7 new (`ReloadingCredentialStoreGapTests`; 425 in all): throttle survives a swap, synchronous subject follows a replacement and a revocation, rename-replace noticed by inode alone, torn read retried and adopted, two failures refused once, 8 tasks resolving across 60 swaps never see a mixed generation, startup still throws with a throttle and the store is a `ThrottlingCredentialStore`.

### Not tested here
- `sealingKey` and `schemes` pass-through (the same parameter plumbing as `throttle`, but no test builds a one-time-code or non-standard-scheme store through a swap).
- `SIGHUP`: not implemented; `reload()` is the check-now hook.
- A real consumer (a host application) on the type.

## [0.9.1] — 2026-11-10

### Added
- **`IdentityDirectory.adopt(_:key:)`**: adds a subject whose first key already exists (an app built with it, so it cannot change), keeping only the key's SHA-256 digest; makes the directory if there are no identity files yet. Refused, with nothing written: a key that is not 16 to 128 visible ASCII characters without a space (`AdministrationFailure.invalidKey`), a taken id (`alreadyExists`). This is what lets the diagnostics hub move the keys it issued from a plaintext file into the identity files without rebuilding Spinner.
- `AdministrationFailure.invalidKey`. An added case is a source break for a `switch` that has no `default`; none is known (the type shipped in 0.9.0, a few hours earlier, and nothing outside the package switches on it), which is why this is a patch release and not 0.10.0.
- Tests: 5 new in `IdentityDirectoryTests` (creates, stores no key, adds beside others, refuses a duplicate, refuses four kinds of bad key).

## [0.9.0] — 2026-11-10

Reloading, administering and minting for the file credential store. Design: `project/plans/proposals/FileIdentityAdministration.md`. Additive: no existing type or signature changes.

### Added
- **`ReloadingCredentialStore`** (an actor, a `CredentialStore`): holds a `FileCredentialStore`, looks at the two files' stamps at most once per interval (one second by default) on a resolve, and adopts a changed pair that loads. **A pair that does not load is never adopted**: the last good store keeps serving and the refusal is reported once through a callback, and again only if the files change again. Startup is still fatal. `reload()` looks at once.
- **`IdentityDirectory`**: create, add a subject, add a further key to a subject (rotation by overlap, with an optional expiry), revoke a subject, set a status (including `honeypot`), revoke one key by its digest prefix (eight or more characters), and list subjects and keys (the digest's first eight characters and the expiry, never a key). **Every change is loaded through `FileCredentialStore` in a staging directory before the live files are replaced**, atomically, roster first; files that already do not load are never written over; a key's text is in no file.
- **`BearerKeyMinter` and `MintedKey`**: 256 random bits as base64url with an optional prefix, and the digest the verifiers file holds. **The caller supplies the random number generator** (`mint(using:)`; there is no `mint()` that reaches for the system's): the package's rule that anything minting randomness is deterministic under test. A service passes `SystemRandomNumberGenerator()` once, at its own entry point; `IdentityDirectory`'s `create`, `add` and `addKey` take it too. `MintedKey` prints neither the key nor any part of it in `description` or `debugDescription`.
- **`SecureIdentityFiles`**: owner-only checks (an absolute path that does not climb, not a symbolic link, the right kind, owned by this user, not readable by group or others), modification `Stamp`s, `makeDirectory` at 0700 whatever the umask, and `replace`, which writes a new file created exclusively and without following a link, flushes it and renames it over the target. These are the dashboard's `SecureFiles` and the file-writing half of its `TenantAdministration`, generalised and with their own error type; the dashboard has not moved onto them.
- DocC article "Running a bearer-key service".
- Tests: 38 new (`BearerKeyMinterTests` 5, `SecureIdentityFilesTests` 9, `IdentityDirectoryTests` 14, `ReloadingCredentialStoreTests` 10), on real files in temporary directories.

### Not tested here
- Behaviour under a real service's request rate: checked after the diagnostics hub adopts it.

## [0.8.0] — 2026-10-28

### Added
- `SealingKey(data:)` and `Pepper(data:)`: either key from its 32 bytes, for one kept somewhere
  other than an owner-only file, such as the Apple Keychain through a Keychain wrapper that hands back an item's bytes. The size rule is the file loaders' (`KeyFileFailure.wrongSize`);
  the owner-only rule is a file's and doesn't apply. A pepper from bytes has the identifier the
  same pepper from its file has, so digests already stored still name it. `Pepper`'s DocC says
  what the Keychain changes against NIST SP 800-63B-4 §3.1.1.2's "hardware-protected area" and
  what it doesn't: encrypted at rest, in memory in use.

## [0.7.1] — 2026-10-25

SwiftIdentity builds on Linux. 0.7.0 did not: the failure was found by swift-oauth's Linux CI,
a consumer's, because this package had no Linux build of its own.

### Fixed
- `Pepper` and `SealingKey` hold a `SymmetricKey`, which swift-crypto does not mark `Sendable`
  on Linux (CryptoKit does), so under Swift 6 strict concurrency they failed to compile there.
  Both are now `@unchecked Sendable` over an immutable `let`, with the justification beside it.
- `RemoteThrottleLedger` used `URLSession` and `URLRequest` without importing
  `FoundationNetworking`, which Linux needs; `BreachedPasswordRange` already did. Its tests too.

### Added
- A Linux CI job (`.github/workflows/ci.yml`, `swift:6.2`: build and test), so a Linux break is
  found here rather than in a consumer.


## [0.7.0] — 2026-10-23

The assurance and passphrase amendment (`AssuranceFactorsAndStandardPassphrases.md`, approved
2026-10-22, revision 4): several factors proving one subject, passphrases to NIST SP 800-63B-4
as published, one-time codes, and a failure ceiling shared across processes and hosts. 372 tests.

### Added

- **`PassphraseCanonicalization`**: NIST SP 800-63B-4's normalization, the stabilized-strings
  process of UAX #15 §12.1 with NFC. Code points unassigned in Unicode 15.0 (the pin) and control
  characters are refused, by position, never stripped. No case mapping, no trimming. Checked
  against all 19,074 cases of Unicode's `NormalizationTest.txt` for 15.0 and 20,000 seeded cases
  from CPython's `unicodedata`.
- **`PassphraseScheme`, `PassphraseSchemes`, `PBKDF2SHA256C1`, `PBKDF2SHA256Legacy`**: digests
  are versioned by scheme, and a deployment can add its own. A scheme derives; the constant-time
  comparison stays in `PassphraseVerifier`.
- **`PassphrasePolicy`**, with the `nist80063B4` and `fips` profiles: NIST SP 800-63B-4's rules for
  choosing a passphrase, applied at issuance only. 15 code points as a sole factor, 8 as part of
  multi-factor, at most 256; a 1 KiB byte cap checked before anything else; every violation named,
  including which blocklist refused it (NIST requires the reason). No composition rule can be
  expressed. `guidance` gives the advice NIST requires verifiers to offer, and `after(_:)` the advice
  for a particular rejection.
- **`PassphrasePolicy.pciDSS4`**: PCI DSS 4.0.1 §8.3.6, at least 12 characters with both a letter
  and a digit (any script). **For PCI deployments only, and not recommended under NIST SP
  800-63B-4**, which forbids composition rules. `appliesPCIComposition` is read-only, so no NIST or
  FIPS profile can be made to apply it; the new violation `.pciRequiresLettersAndDigits` is only
  ever reported by this profile. Lockout (§8.3.4) and 90-day change (§8.3.9) are left to
  `ThrottlePolicy` and the deployment, against the standard's own text.
- **Blocklists:** `PassphraseBlocklist` (whole-password comparison, may throw), `ContextWords` (the
  subject's and service's names and their derivatives), `CommonPasswords` and
  `BundledCommonPasswords`: SecLists' 10,000 most common passwords, MIT licensed, imported by
  `scripts/import-common-passwords.py` with provenance in `Resources/COMMON-PASSWORDS.md`. A
  blocklist that can't answer refuses the passphrase (`blocklistUnavailable`) rather than being
  skipped. `foldsCompatibilityForBlocklist` optionally also compares an NFKC-folded copy.
- **`BreachedPasswordRange`**: passwords "obtained from previous breach corpuses" (800-63B-4
  §3.1.1.2), by k-anonymity range lookup over Have I Been Pwned's Pwned Passwords API or a
  compatible service. SHA-1 of the canonical passphrase (the protocol's choice); only the 5-hex
  prefix is sent, the 35-hex suffix is matched locally, and `Add-Padding: true` is requested, with
  count-0 padding never a match. `minimumCount` sets the fewest sightings. The transport is
  injected; `urlSession(timeout:)` requires a timeout. A non-200 status, a malformed line, a body
  over 2 MiB or a transport error throws, so the policy refuses as `blocklistUnavailable(.breached)`;
  `failsOpen` is the documented opt-in alternative. Off by default: neither profile includes it.
- **Factors and assurance:** `FactorClass` (knowledge, possession, inherence), declared per
  credential kind through `Credential.factorClass` and `isPhishingResistant`, both requirements
  with defaults; `Assurance` (single-factor, multi-factor, phishing-resistant), always computed;
  `VerifiedFactor`, `Authentication`, `AuthenticationResolution`.
- **`Authenticator`**: resolves several credentials through the first store that recognizes each,
  requires one subject, and computes assurance. `authentication(for:)` is the caller's view, an
  `Authentication` or nil.
- **`CredentialStore.resolveVerifying(_:)`**: a requirement with a default that reports the
  algorithm a store verified with. Every existing store compiles unchanged and reports none.
- **`IdentityEvent.algorithm`**, optional, defaulting to nil.
- **One-time codes (RFC 6238 TOTP):** `OneTimeCode` (possession, not phishing-resistant),
  `OneTimeCodeParameters` (HMAC-SHA-1, 6 digits, 30 s by default; SHA-256/512 and 8 digits
  selectable; recorded as `totp-sha1-6-30`), and `OneTimeCodeVerifier`: a 160-bit key from the
  caller's generator, sealed at rest under a `SealingKey` (AES-256-GCM, a 32-byte owner-only file
  held apart from the store) and bound to its subject. `matchingStep(_:at:sealingKey:window:)`
  checks ±1 step in constant time; `enrollmentURI(issuer:account:sealingKey:)` is the
  `otpauth://` URI an app scans. Checked against RFC 6238 Appendix B (all 18 vectors) and RFC
  4648 §10 (Base32), imported by `import-totp.py`. Accepting each code once, and the failure
  ceiling, arrive with the ledger.
- **Conformance:** two requirements, `canonicallyEquivalentPassphrasesMatch` and
  `algorithmIsReported`, with capabilities `.canonicalPassphrases` and `.algorithmRecords` (both
  in `.all`) and fixtures `canonicalPassphrase` and `ActiveSubject.algorithm`. A capability
  claimed without its fixture is inconclusive, so it can't pass by omission. Each requirement has
  a mutant the suite is shown to catch. `ReferenceCredentialStore` canonicalizes passphrases and
  reports `reference-sha256`.
- **`FileCredentialStore` verifies one-time codes**: `totp` lines in the verifiers file, opened
  with a `sealingKey:` given at init. Each attempt is counted before it's checked, a matching
  code is accepted only if its step is later than the last one used (`ThrottleLedger.consume`,
  through the new `FailureThrottle.consume(step:for:)`, which fails closed), and the app is
  disabled at the ceiling under its own `ThrottleKey.oneTimeCode(subjectID:verifiers:)`, so
  enrolling a new app rebinds it. Startup-fatal: `totp` lines with no sealing key, no throttle,
  a sealing key that doesn't open a line (named), or a malformed line.
- **`FileCredentialStore.resolveVerifying(_:)`** reports what it verified with, from the record:
  the passphrase scheme, the one-time-code parameters, or `sha256`. Every audit event for a
  verification carries it.
- **Authenticators presented together are disabled together** (NIST SP 800-63B-4 §3.2.2):
  `Authenticator(…, throttle:)` checks every credential in a set, so each throttled one is counted,
  and when any is disabled it disables all of them through `FailureThrottle.disableTogether(_:)`
  (a new `ThrottleLedger` requirement, atomic in both ledgers; it fails closed). Stores say which
  key a credential counts under through `ThrottlingCredentialStore`, which `FileCredentialStore`
  adopts. `FailureThrottle.state(_:)` reads a key's state.
- **`ThrottleLedgerConformance`**, in `SwiftIdentityConformance`: the bar any `ThrottleLedger` must
  clear, black-box. Eleven requirements: counted before checked, backoff refuses uncounted, the
  ceiling disables and stays disabled until rebound, a burst one below the ceiling admits exactly
  one, concurrent attempts on two handles lose no count, one-time-code steps are a high-water
  mark, disabling together, and (for a `.persistent` ledger) surviving a new handle. Both shipped
  ledgers pass; each requirement has a broken ledger it is shown to catch.
- **`ThrottleLedgerService` and `RemoteThrottleLedger`**: one host keeps the ledger and the others
  reach it over HTTPS, so the ceiling is shared across hosts. The service is mounted by the
  consumer's server (no socket here; TLS required), resolves each host's `BearerKey` on every
  request (revocation is immediate), rate-limits per client, caps bodies (64 KiB), subject IDs,
  authenticator names and keys per request, and refuses a time more than `maximumClockSkew`
  (default 5 minutes) from its own clock. The remote ledger throws on any failure, so an
  unreachable ledger host fails closed. It passes `ThrottleLedgerConformance`, over memory and
  over a file ledger with restarts. `RemoteThrottleLedger.urlSession(url:key:timeout:)` requires
  a positive timeout.
- **`FileCredentialStore(…, schemes:)`**: the passphrase schemes a deployment accepts. Without
  it, a deployment on the `owasp` profile would have written `argon2id-c1` lines its own store
  refused at startup.
- **`Pepper` and `PepperedScheme`** (P15): a verifier-only secret key, from the caller's generator,
  in its own owner-only file, applied as HMAC-SHA-256 over any scheme's output. The identifier is
  the base's plus `+p<fingerprint>`, so a digest names the pepper it needs and adding or rotating
  one is reported by `needsUpgrade`. Not hardware-protected: a file, on every platform.
- **`KeyFileFailure`**: the 32-byte, owner-only, never-overwritten rules the sealing key and the
  pepper share. `SealingKey.Failure` is now an alias for it.
- **`PassphraseVerifier.needsUpgrade(to:)`**, `scheme` and `parameters`, and
  `init(for:using:parameters:schemes:)` / `init?(encoded:schemes:)`.
- **`ThrottleLedger`, `ThrottleKey`, `ThrottleState`, `InMemoryThrottleLedger`,
  `FileThrottleLedger`** (P13, P22): where `FailureThrottle` keeps its counts, keyed by subject
  *and* authenticator. `FileThrottleLedger` is one owner-only file per host, every operation a
  read-modify-rename under an `flock(2)` on a companion lock file, so every process on the host
  shares one count; tested with two real processes racing. A permissive or unparseable ledger is
  startup-fatal, like `FileCredentialStore`'s files. It writes only when the state changes.
- **NIST's ceiling** (P13): `ThrottlePolicy.ceiling`, default 100, validated to `1...100` by a
  new throwing `init(threshold:backoff:ceiling:)`. At the ceiling the authenticator is
  disabled, and stays disabled through backoff expiry, successes and restarts, until rebound.
  `FailureThrottle.recordFailure(involving:)` and `ThrottleLedger.recordFailure(involving:at:)`
  disable every authenticator an attempt involved when one reaches it.
- **`ThrottleKey.passphrase(subjectID:verifiers:)`**: a passphrase's key is derived from its
  verifiers' salts, so issuing a new passphrase rebinds it with no ledger step to remember.
  `ThrottleLedger.rebound(_:)` stays for explicit administrative use, and
  `FileCredentialStore.throttleKey(forPassphraseOf:)` says which key to rebind.
- **`ThrottleLedger.consume(step:for:)`**: an atomic high-water mark for one-time code steps,
  a protocol requirement rather than a defaulted extension.
- **`ThrottleLedger.beginAttempt(_:at:)` and `FailureThrottle.beginAttempt(_:)`** (P13): an
  attempt is refused, or counted as a failure, in one atomic step *before* it is checked; only a
  match is reported afterwards, with `recordSuccess`. Checking and then recording left the
  derivation between two ledger operations, so a burst of guesses at 99 failures all passed the
  check; now exactly one is admitted. A ledger write per admitted attempt, one more for a
  success, none for a refusal.
- `FailureThrottle.init(ledger:now:)` and key-based `shouldRefuse(_:)`, `recordFailure(_:)`,
  `recordSuccess(_:)`.
- **`Argon2id`**: RFC 9106 Argon2id (version 0x13) in pure Swift, on a pure-Swift BLAKE2b
  (internal; swift-crypto has none). Lanes, four sync points, secret and associated data.
  Parameters below RFC 9106's minimums or above the declared caps (1 GiB, 32 passes, 16 lanes)
  are refused by name before any memory is allocated. Matches the RFC 9106 §5.3 tag and the
  memory words it prints after each pass, and 64 seeded differential cases from OpenSSL's
  independent `ARGON2ID` KDF (`Harness/Argon2id/`, never a dependency). BLAKE2b is checked
  against RFC 7693 Appendix A and the official BLAKE2 known answers.
- **`Argon2idC1`**: the `argon2id-c1` scheme, Argon2id over the canonical secret with parameters
  stored as `m=<KiB>,t=<passes>,p=<lanes>`. **Not in `PassphraseSchemes.standard`**, which still
  refuses it. `isBelowCurrentCost` compares against OWASP's minimum, so a digest with m < 19456
  KiB or t < 2, or parameters that don't decode, is re-derived at the next sign-in.
- **The amendment's Argon2id gate (§9) passes.** Beyond the RFC 9106 vector and the 64 OpenSSL
  cases:
  - **phc-winner-argon2**, the reference, through its `argon2` CLI (Homebrew 20190702_1):
    `Harness/Argon2id/generate-phc.py` refuses to run unless the CLI first reproduces all 24
    OpenSSL cases it can express, then writes 52 seeded cases, 2 each at m=19456 t=2 p=1 and
    m=65536 t=3 p=4. All 52 match (`argon2id-phc-winner-argon2.txt`).
  - **`mimiclone/argon2-swift`**, pure Swift with its own BLAKE2b, wrapping no C: built by its
    own harness package, `Harness/Argon2idSwift`, pinned to revision `0f6581ee` (v1.0.4) and
    never a dependency. It must reproduce RFC 9106 §5.3 first; then 52 seeded cases, secrets and
    associated data among them, 2 each at the same deployment parameters. All 52 match
    (`argon2id-argon2-swift.txt`).
  - **Timing within 2× of the reference**, release build, CPU time, on an M1 Max under heavy
    load: 1.45× at m=19456 t=2 p=1 (36.3 ms against 25.0 ms) and 1.38× at m=65536 t=3 p=4
    (194.8 ms against 141.0 ms). `Harness/Argon2idTiming` measures it; `Harness/Argon2id/TIMING.md`
    records the machine, date and method. Measured on arm64 only; the deploy host is x86_64.
- **`PassphrasePolicy.owasp`**: NIST SP 800-63B-4's rules, every one the same as `nist80063B4`'s,
  with the derivation `argon2id-c1` at OWASP's recommended minimum, m=19456 KiB, t=2, p=1. It
  accepts `pbkdf2-sha256`, `pbkdf2-sha256-c1` and `argon2id-c1`, so existing digests verify and
  upgrade. Opt-in: OWASP's first choice, not on NIST's list (800-63B-4 names SP 800-132, which is
  PBKDF2). Never part of `nist80063B4` or `fips`, and **PBKDF2 stays the default.**

### Testing

- **Mutation testing**, by a harness written here (`Harness/Mutation/`, stdlib Python, seeded): up
  to 25 mutants per file across the verifier, schemes, canonicalization, Authenticator, ledgers,
  Argon2id, BLAKE2b, one-time codes and policy. Of 54 survivors, 32 were test gaps, now closed
  (among them: `PassphraseVerifier.==` had no test; a throttle key that hashed only the salt's
  length would have let a reissued passphrase inherit the old count; the ledger's entry limit
  was untested); 18 are equivalent and 4 need fault injection, each explained in `REPORT.md`.
  No product bug.

### Documentation

- Articles: **Passphrase standards** (each NIST rule and where it lives, the profiles, the
  corrections the published text forced), **Signing in with several factors** (enrolling an app,
  verifying a passphrase and a code), **Extending SwiftIdentity** (what a store, scheme or ledger
  must pass), and **Threat model** (guessing, factors, secrets at rest, the shared ledger, quantum
  posture). The catalogue's front page said "Nothing is implemented yet" through six releases; it
  now organizes every public type.

### Changed

- **iOS 17 and visionOS 1 are declared platforms**, beside macOS 14, to match SwiftCLIKit. Both
  were built before being declared.

- **New passphrase digests are `pbkdf2-sha256-c1`**, over the canonical secret, so "é" typed as
  one code point or two matches either way. Existing `pbkdf2-sha256` digests keep verifying,
  byte for byte as before, and are never written again.
- **An unknown scheme fails closed**: the stored value doesn't decode, which the file store
  already treats as startup-fatal.
- **`PassphraseVerifier.rounds` is now `Int?`**, read from the stored parameters; it's nil for a
  scheme whose cost isn't a round count. Source-breaking for a caller that used it as `Int`.
- `PassphraseVerifier.Failure` gains `.refused(_:)` and `.invalidParameters`.
- **`Authenticator` no longer stops at the first refusal**: it checks every credential, then
  refuses the set with the first refusal's reason. The answer is unchanged; the work isn't.
- **`ThrottleLedger` gains `disableTogether(_:)`**, a requirement: a ledger written outside this
  package must implement it.
- **`IdentityEvent.Outcome` gains `.subjectMismatch`.** Source-breaking for an exhaustive `switch`
  outside the package, accepted at 0.x (amendment §15.4). One host application maps every outcome to a log
  level and will need a line for it.
- **`FailureThrottle` keeps its counts in a ledger, and its DocC records the reversal.** It
  said the counter "does not survive a restart, deliberately" and is "per-process". Both are
  quoted there and reversed for the ceiling: a per-process 100 is 300 across three instances,
  and NIST requires disabling (§15.1). The default ledger is still in memory, so behaviour
  below the ceiling is unchanged for a deployment that doesn't pass one.
- **A ledger that throws refuses the attempt**, audited as `.throttled`, even for the right
  passphrase. So is a disabled passphrase. The `Outcome` set is unchanged.
- **`FileCredentialStore` counts a passphrase attempt before deriving it**, through
  `beginAttempt`, rather than checking the throttle and recording the outcome afterwards.
- **`FileCredentialStore` throttles by passphrase key, not by subject ID.** Every attempt naming
  a subject with no passphrase counts under one fixed key, `ThrottleKey.unknownPassphrase`, so
  naming strangers can't grow a ledger file.
- `FailureThrottle.shouldRefuse(subjectID:)`, `recordFailure(subjectID:)` and
  `recordSuccess(subjectID:)` are now `async`; they were actor-isolated, so callers already
  awaited them.

### Fixed

- **The common-password list was a resource bundle, and SwiftPM's accessor stops the process when
  the bundle isn't beside the binary.** A deployment copying only its executable would have
  crashed at the first passphrase check; the gate's doc-run caught it when an article first
  evaluated a policy. The list is now generated as Swift source and compiled in;
  `CommonPasswords.bundled()` no longer throws, and the package ships no resources.

- **A passphrase claiming a subject with none was refused without a derivation**, so its timing
  said who had a passphrase. The amendment's P17 row asks for dummy work; the store now derives
  against a verifier with the first stored passphrase's scheme and cost, so either refusal costs
  the same. This reverses a comment that called the timing "already public by design".

- **The work-factor tests measured wall-clock time**, and on a machine with a load average over a
  hundred the gate caught one flipping fail→pass against an unchanged package. They now measure
  the thread's CPU time, which counts only the derivation's own work.

### Found

- **Foundation's `precomposedStringWithCanonicalMapping` isn't NFC on its own.** It leaves a
  precomposed Hangul LV syllable and a following trailing jamo apart ("가" + "ᆨ" should compose to
  "각"), and missed a Tibetan reordering. Unicode's conformance file caught it. NFC here is
  decomposition then composition, as UAX #15 defines it, which passes every case.

## [0.6.3] — 2026-10-21

No API changes. The release that makes the package publishable.

### Changed

- **Licensed MIT.** The repository had no license, which would have left a public copy with no
  permission to use it.
- **SwiftDeterminism resolves over HTTPS.** The `git@github.com:` URL worked only for a machine
  holding a GitHub SSH key, which no public consumer can be assumed to have. SwiftDeterminism is
  a public repository.
- **The README's status was a month stale.** It said "Design stage. Nothing is implemented"
  through six releases of implementation. It now says what exists.

## [0.6.2] — 2026-09-12

### Fixed

- **The package declared no platform floor**, so it inherited whatever minimum the building
  toolchain happened to use. `SHA256.hash(data:)` requires macOS 10.15, which compiled cleanly on
  a Swift 6.4 toolchain and failed outright on the 6.3.3 one the first consumer's deploy host
  runs:

      error: 'hash(data:)' is only available in macOS 10.15 or newer

  It had built locally for three days and could never have built there. Nothing surfaced it until
  something was actually deployed, which is the argument for deploying early rather than for
  building carefully.

  Now `.macOS(.v14)`, matching the consumers that exist rather than claiming a floor nobody
  tests.

## [0.6.1] — 2026-09-12

### Added

- **`IdentityEvent.Outcome` is `CaseIterable`.** A consumer classifying every outcome — mapping
  each to a log level, say — can now prove the classification is total. An exhaustive `switch`
  already catches a new case at compile time; enumerating them is what lets a test assert the
  other half: that exactly one outcome is loud enough to wake somebody.

## [0.6.0] — 2026-09-12

**The audit seam is reachable.**

### Added

- **`FileCredentialStore` and `SessionStore` both take an `audit:`.** `IdentityAudit` has been a
  public protocol since 0.1.0 with no parameter anywhere that accepts one — a hook nobody could
  hang anything on.

  It sat unused because `Resolution` had solved most of what the original design wanted from it:
  the resolution already tells the service **what** happened. What it cannot tell them is
  **who**. `refused(.honeypot)` reports that a tripwire fired; a deployment holding several
  leaked credentials needs to know *which one* somebody found, and that fact exists only inside
  the store. The same is true of a revoked subject and of a throttled one — the subject being
  guessed at is exactly what a service watching for a guessing run wants.

  Every exit from `resolve` goes through one reporting function rather than recording at each
  `return`. An outcome added later that forgets to record would be invisible, because a missing
  audit line looks exactly like a thing that did not happen.

  **It fires on every resolution, including successes**, which for an API authenticated by a
  bearer key is once per request. Nothing is filtered here: a library that decides which events
  matter has decided it for every consumer. A consumer wanting only refusals should filter, and
  should not wire this to a synchronous disk write.

  `nil` by default, so every existing call site behaves exactly as before.

## [0.5.0] — 2026-09-11

**The second silent-drop in one day, and the end of the tolerance that allowed both.**

### Changed

- **A shapeless attribute chunk is now startup-fatal.** Attributes are comma-separated pairs, so
  `scopes=a,b` — the natural way to write a list, and unwriteable here because the comma already
  separates pairs — parsed as `scopes=a` plus a chunk with no `=`, and the parser skipped that
  chunk in silence. The list was truncated, the roster read correctly to a human, and nothing
  said otherwise.

  This is the same failure as 0.4.0's fifth field, one level down, found the same afternoon by
  the same consumer writing the same file.

  **The tolerance was justified in a comment, and the justification was wrong.** It read: *these
  are the consumer's own claims, which this package never interprets, so a malformed one costs an
  attribute, not a login.* True of the attribute and false of the consequence — the first
  consumer to use attributes put an authorisation tier and a scope restriction in them, so a
  dropped attribute was a dropped **security setting**. A package that will not default an
  unknown status, and will not accept a passphrase stored as a bare digest, should not have been
  shrugging at this.

  A value may still contain `=`; only the first one splits. An **empty value is still
  well-formed**, because `tier=` says the key is set to nothing, and a consumer may want to tell
  that apart from the key being absent.

  **This can break a roster that currently loads**, which is the intent — a file it breaks on is
  a file that is not doing what its author wrote.

## [0.4.0] — 2026-09-11

**A roster line can no longer say something nobody reads.**

### Changed

- **A subject line with a fifth field is now startup-fatal.** The roster is
  `<id> <kind> <status> [key=value,…]`, where the attributes are one comma-separated field. The
  old parser read the fourth field and dropped anything after it in silence, so writing
  `tier=parent scopes=19-coprock` — a space instead of a comma — parsed the tier, discarded the
  scope restriction, and reported nothing.

  A host application's web view lost a scope restriction to exactly that, and the only reason it surfaced
  was a test that happened to assert the scope. A security setting that is written down, not
  applied, and does not say so is the failure mode this package refuses everywhere else; it
  should never have been reachable here.

  **This can break a roster that currently loads.** That is the intent: a file it breaks on is a
  file that is not doing what its author wrote. The failure is at startup, never at request
  time, like every other malformed line.

## [0.3.0] — 2026-09-11

**What the first real consumer found.** A host application's web view began integrating against 0.2.0 and
hit both of these on the first day. Neither would have been free to fix later.

### Added

- **`FileCredentialStore.subject(id:)`.** `SessionStore`'s initialiser asks for
  `(String) async -> Subject?` and nothing in this package could answer it: the roster was
  private and nothing read it by id. A package that vends both halves of a seam and cannot join
  them has not finished the seam.

  It returns revoked and honeypot subjects, carrying their status, rather than hiding them. That
  is the point rather than an oversight — `SessionStore` re-reads status on every resolution so
  that a revocation ends a live session, and it can only do that if the subject comes back.
  Returning `nil` for them would make a revocation indistinguishable from a deleted roster line,
  and a later caller would read `nil` as "no objection".

### Changed

- **`ICSHex` is now `Hex`.** A calendar package's name for a hex formatter, arrived here by copy,
  public API in a package that has nothing to do with iCalendar. Renamed while the only uses were
  this package's own tests.

  **This is source-breaking**, which is why it is a minor bump under 0.x rather than a patch. A
  consumer calling `ICSHex.byte` renames the call; there is no behaviour change. It happens now
  because the cost of this rename only ever grows.

## [0.2.0] — 2026-09-10

**Phase 2: humans.** The kind a person types, the counter that makes guessing it pointless, and
the session that follows a successful one.

Additive: every 0.1.0 API keeps its shape, and `FileCredentialStore`'s new `throttle` parameter
defaults to none. One behaviour did change — a passphrase stored as a bare SHA-256 digest is now
**startup-fatal** rather than silently unverifiable. No deployment holds one, because no store
could accept a passphrase before this.

### Added

- **`PassphraseVerifier`, and the slow path the design has promised since §4e.** A passphrase is
  the only credential kind here a person could plausibly guess, and it is now the only one
  verified at a cost: PBKDF2-HMAC-SHA256, 600,000 rounds by default — OWASP's 2023 figure — with
  a floor of 210,000 that swift-crypto enforces itself.

  Every other kind is still compared against a fast hash. That is not an oversight: a work factor
  defends a guessable secret and buys nothing against 256 bits of machine randomness, where it
  would be paid on every request to defend against nothing.

  **The fast path is now closed to passphrases outright.** `FileCredentialStore.digest(of:)`
  returns nil for one, so a passphrase cannot be checked at the speed of the kinds that need no
  protecting.

  **The stored form is one self-describing field** — `pbkdf2-sha256$<rounds>$<salt>$<digest>` —
  so the verifiers file keeps `<subject> <kind> <verifier> <expires>` for every kind. The round
  count travels with each verifier rather than being assumed, so raising it ages existing
  passphrases into a rotation rather than a parse failure. The algorithm prefix is what lets a
  better KDF later be told apart from this one rather than silently mis-derived.

  **The subject is derived into the verifier**, not merely stored beside it. A random salt
  already stops two people choosing the same words from colliding; binding the subject
  additionally means a verifier line moved to another subject in the file stops working — which
  is what makes a hand-edited roster safe to hand-edit.

  **A passphrase is found by the subject it names, not by scanning.** Unlike every other kind it
  carries a subject id, so there is nothing to search — which matters here more than elsewhere:
  deriving against every stored passphrase would cost hundreds of thousands of rounds per record
  and turn a login into a denial of service against the server.

  A bare hex digest on a passphrase line is **startup-fatal**, under its own named failure. Such
  a value was written before this store could hold a passphrase, and would otherwise sit in the
  file looking correct and verifying nothing.

  Two tests measure the work factor rather than assuming it. Every functional test would pass
  just as happily against one round as against six hundred thousand.

- **`FailureThrottle`, so `ThrottlePolicy` stops being a type describing a defence nothing
  implemented.** Consecutive passphrase failures are counted per subject; crossing the threshold
  refuses the next attempt **unchecked**, which is the point — running the KDF anyway would let a
  guesser spend six hundred thousand rounds of somebody else's CPU per attempt.

  **Backoff, not lockout.** A lockout is a denial-of-service primitive handed to anyone who knows
  a subject id: in a household, one person shutting another out of the boiler instructions by
  being annoying, with nobody let back in without an administrator. The penalty doubles per
  failure and **is capped at an hour** — doubling without a ceiling reaches a wait no person
  outlives, which is a lockout arrived at by arithmetic rather than by decision.

  A success clears the count, because the failures that matter are consecutive: someone who
  mistypes twice a week for a year is not gradually locked out of their own house.

  **Passphrases only.** A bearer key is never throttled however often it is wrong, and there is a
  test that presents a wrong one twenty times to prove it.

  **It does not survive a restart, deliberately** — persisting would mean a store write per failed
  attempt, an amplification a guesser controls. And the counter is **per process**: a deployment
  running several instances gives a guesser one allowance each. Both are §4e's recommendations,
  taken and written down rather than discovered later.

  The store now **claims `.throttling` in the conformance suite and is judged on it** — both
  requirements measured and passed, asserted directly, since `isConformant` is also true for a
  store that declines everything.

- **`SessionStore` and `MintedSession` — Phase 2 complete.** Sessions minted at login,
  short-lived, revocable one at a time or all at once, and never a durable identifier.

  **The subject's status is read at every resolution, never snapshotted at login.** This is the
  property the type is shaped around: a session carrying a copy of its subject would keep working
  after that subject was revoked, until it happened to lapse, so "revoked" would mean "revoked,
  eventually, probably". Revoking a subject now ends their sessions without anyone ending them,
  and a honeypot subject's session reports itself like any other presentation.

  Separate from `CredentialStore` per §4b(4): a deployment that later adopts an identity provider
  takes its sessions from the provider and its capability tokens from here, and fusing the two
  would give that provider's single logout nothing to propagate into.

  Tokens are 128 bits from a generator the caller supplies, and **only a digest is stored** — the
  value is returned once and cannot be recovered from the store. Digests are compared by scanning
  rather than by lookup, for the same reason `FileCredentialStore` does: a dictionary would be
  faster and would leak the answer's position through timing.

### Fixed

- **A timing test that was actually flaky**, caught by the gate rather than by a failure: it
  reported the assertion flipping fail→pass against a byte-identical package, which is a race and
  not a code change. It compared single measurements; it now compares the fastest of several
  runs, since noise only ever adds time.

## [0.1.0] — 2026-09-08

First tagged version. Cut because the package acquired its first consumer: a passkey package's
adapter product resolves a passkey assertion to a `Subject`, and a consumer pinned to a branch
is a consumer with no way to say which version it was built against.

**Phase 1 only.** The passphrase KDF, sessions and throttling are designed and not implemented;
`ThrottlePolicy` exists as a declaration. Nothing here should be read as a claim that a
passphrase is safely stored, because no store yet accepts one.

### Fixed

- **The conformance suite could not judge a credential kind declared outside this package.**
  `kinds do not cross` was checked by re-presenting a `BearerKey` as a `CapabilityToken`, which
  the suite could only build for the kinds defined here — so any consumer that declared its own
  kind, which is the case `Credential` was made a protocol to allow, got a `gap` on the one
  requirement most worth testing for it.

  `Fixtures` now accepts `activeAsAnotherKind`, because only the implementer can say what "the
  same proof, offered as something else" means for their kind. The old derivation remains the
  fallback.

  Found by the first real out-of-package store rather than by inspection, which is what the
  suite was built to do — and the gap turned out to be the suite's, not the store's.

### Added

- **`FileCredentialStore` — Phase 1, and the first store that can actually hold anything.**
  Two files in a directory: `subjects` says who exists, `verifiers` says what proves them.
  Only the second is sensitive, so the roster can be handed to someone for review without
  exposing anything.

  It holds **SHA-256 digests and no secrets**, with one consequence worth stating: the store
  cannot check a credential's entropy, because it never sees the credential. That check belongs
  to whatever mints them.

  Every refusal is **startup-fatal** — a credential store that silently serves nobody and one
  that silently serves everybody both look like "no error" from outside. Ten named failures, each carrying the file and, where it can, the line.
  Two are worth calling out: an unknown status is refused rather than defaulted, because
  `active` would turn a typo into an authentication and `revoked` would silently lock someone
  out; and one digest claimed by two subjects is refused, because whichever won would be
  arbitrary and the loser would be authenticated as somebody else.

  It clears the conformance suite it was written against.

- **`Credential` is a protocol rather than an enum.** A provider integration adding a kind
  nobody has named yet is a new type in the consumer's own package, where a new enum case is
  source-breaking for everyone who switched over it. The cost — a store can no longer switch
  exhaustively — lands on the store, and the conformance suite already asserts the behaviour
  that would be lost.


### Scaffolding

- Package scaffolded from the project's guidelines framework v2.2.0.
- `project/plans/proposals/SubjectsAndCredentials.md` — the design: subjects, credential kinds
  that are not all browser-shaped, status as a verb (`active` / `revoked` / `honeypot`), and the
  line between identity and entitlement.
- `project/master_plan.md` — mission, the split against SwiftOAuth, and the roadmap.

The proposal came before the code, which is why the code it produced is the shape it is.

[Unreleased]: https://github.com/jpurnell/swift-identity/compare/1.0.0...HEAD
[1.0.0]: https://github.com/jpurnell/swift-identity/compare/0.16.0...1.0.0
[0.16.0]: https://github.com/jpurnell/swift-identity/compare/0.15.0...0.16.0
[0.15.0]: https://github.com/jpurnell/swift-identity/compare/0.14.0...0.15.0
[0.14.0]: https://github.com/jpurnell/swift-identity/compare/0.13.2...0.14.0
[0.13.2]: https://github.com/jpurnell/swift-identity/compare/0.13.1...0.13.2
[0.13.1]: https://github.com/jpurnell/swift-identity/compare/0.13.0...0.13.1
[0.13.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.13.0
[0.12.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.12.0
[0.11.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.11.0
[0.10.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.10.0
[0.9.1]: https://github.com/jpurnell/swift-identity/releases/tag/0.9.1
[0.9.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.9.0
[0.8.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.8.0
[0.7.1]: https://github.com/jpurnell/swift-identity/releases/tag/0.7.1
[0.7.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.7.0
[0.6.3]: https://github.com/jpurnell/swift-identity/releases/tag/0.6.3
[0.6.2]: https://github.com/jpurnell/swift-identity/releases/tag/0.6.2
[0.6.1]: https://github.com/jpurnell/swift-identity/releases/tag/0.6.1
[0.6.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.6.0
[0.5.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.5.0
[0.4.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.4.0
[0.3.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.3.0
[0.2.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.2.0
[0.1.0]: https://github.com/jpurnell/swift-identity/releases/tag/0.1.0
