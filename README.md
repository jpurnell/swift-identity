# SwiftIdentity

**Who is asking, and are they still allowed to be here?**

Subjects — the people and services a system knows — and the credentials that prove them. So
that a name in a record is something the system verified, rather than something a caller typed.

```
Subject          who: a stable id, a kind, a status, consumer-defined attributes
Credential       the proof: bearer · capability · passphrase · one-time code · session · oauth subject
CredentialStore  a protocol; verification is constant-time and fails closed
Authenticator    several credentials, one subject, and how strongly it was proven
```

## Why this exists

The same hole turned up in four services at once. A decision log recording its owner as a
free-text `String`. A vault that could not say who completed a job, because every request
arrived on one shared token. A service intended to be commercial that could not revoke one
customer without revoking all of them. A guidelines server that could not tell organisations
apart.

The first design solved it inside one of those services. That was the wrong level, and its own
adversarial review said so.

## What it is not

**Not an OAuth library.** [SwiftOAuth](https://github.com/jpurnell/swift-oauth) is that, and
should stay spec-shaped. What OAuth does not model is the subject that outlives any one token —
and an authorization flow that never authenticates a person records which *application* asked,
never who.

**Not an entitlement system.** What a subject may *do* belongs to the consumer. Tiers, plans and
decision roles are the same shape only by coincidence.

**Not browser-only.** A shared speaker cannot follow a redirect; a calendar client cannot send
an `Authorization` header. A capability URL, a bearer key and an OAuth login must resolve to the
same subject, or identity is only true on the web.

## Status

**0.16.0** can bring a stored passphrase digest up to the scheme the deployment writes when its owner signs in. It is opt-in and per call: `resolveVerifying(_:upgrading:)` with `.report` says a digest needs upgrading and writes nothing, and with `.rewrite(using:)` also replaces the stored line, only after a successful sign-in, under a lock it tries once and by an atomic rename; an upgrade that isn't written never refuses a sign-in. **Every reader and every administration tool of a verifiers file must be on 0.16.0 or later before any process asks for a rewrite:** a version before 0.15.0 refuses the whole file once it holds an upgraded digest, and one before 0.16.0 changes the files without the lock. `IdentityDirectory` now takes that lock for every change, so a directory holds a `verifiers.lock` after the first one. 0.15.0 writes new passphrase digests as PBKDF2-HMAC-SHA512 (`pbkdf2-sha512-c1`, 300,000 rounds by default) and splits the round floor in two: nothing is written below OWASP's figure for the hash (220,000 for SHA-512, 600,000 for SHA-256), and everything stored from 210,000 still verifies and is marked for upgrade. **Two things break:** a write below the new floor is refused, and a version before 0.15.0 can't read the new digests, so there is no going back without reissuing them. 0.14.0 added `FileCredentialStore(subjects:verifiers:directory:…)`, the store from text a caller has read and trusted itself (a service under its own OS user reading group-readable files). **0.13.0** (per-key metadata: when, by whom, label, class, predecessor; **`revokeKey` now marks a key revoked and keeps it listed**, `removeKey` deletes; last-used time, address and count are kept in memory and written about once a minute, so a crash can lose up to a minute of them), pre-1.0, in use. 0.12 added `IdentityDirectory.issuePassphrase`, which generates a passphrase and keeps only its verifier; rotating one lifts a disabled passphrase. 0.10 made the reloading store keep its throttle across a swap and offer a synchronous `subject(id:)`. 0.9 added `ReloadingCredentialStore`, `IdentityDirectory`, `BearerKeyMinter` and `SecureIdentityFiles`, so a service can add, rotate and revoke keys while it runs, and (0.9.1) adopt a key it already issued by its digest (see the DocC article *Running a bearer-key service*). On top of 0.6's subjects, credentials, stores, sessions, audit and
conformance suite:

- **Several factors.** `Authenticator` requires every credential presented together to prove one
  subject, and computes the assurance (single-factor, multi-factor, phishing-resistant) from the
  factor classes that did. One-time codes from an authenticator app (RFC 6238), with keys sealed
  at rest, make "passphrase plus a code" multi-factor anywhere, a terminal included.
- **Passphrases to NIST SP 800-63B-4**, checked against the published text: NFC normalization,
  length in code points, no composition rules, blocklists that give their reason, guidance,
  and a persisted 100-failure ceiling that disables until a new passphrase is issued, shared
  across processes and hosts. Profiles for NIST (the default), FIPS, OWASP (Argon2id, written here
  in pure Swift) and PCI DSS (which needs a composition rule NIST forbids, so it's PCI only).
  Digests are PBKDF2-HMAC-SHA512 unless a deployment chooses otherwise; the keyed-hash (pepper)
  step NIST lists as a SHOULD is available and off by default. Older digests keep verifying, and a
  host can have each one upgraded at its owner's next sign-in.
- **Algorithm records**, so a deployment can find every classical credential later.

See the DocC articles *Passphrase standards*, *Signing in with several factors*, *Extending
SwiftIdentity* and *Threat model*.

## Requirements

Swift 6.2+ (tools-version 6.2), macOS 14, iOS 17 or visionOS 1. No C dependencies; swift-crypto
is the one runtime dependency.

## License

MIT — see [LICENSE](LICENSE).
