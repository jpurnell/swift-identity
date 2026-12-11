# Compatibility and upgrading

What 1.0.0 promises, what a minor may change, and how to move between versions without losing a directory.

## What is promised

Everything declared `public` in the `SwiftIdentity` and `SwiftIdentityConformance` products is stable for all of 1.x. Code that
compiles against 1.0.0 compiles against every later 1.x.

The promise covers **bytes** as well as source, because stored files outlive code:

- Every 1.x reads every `subjects` and `verifiers` file written by 0.14.0 or later, and every one 1.x writes.
- A scheme identifier (`pbkdf2-sha256`, `pbkdf2-sha256-c1`, `pbkdf2-sha512-c1`, `argon2id-c1`) never changes what it derives, and
  1.x never loses the ability to verify one. The set only grows.
- The throttle ledger file is version 1 for all of 1.x. The usage file (`keyusage`) and the remote ledger's JSON are additive-only:
  a field may be added, never changed or removed.
- `verifiers.lock` is an empty, owner-only file next to `verifiers`.
- Nothing is read that is not understood: an unknown scheme identifier refuses the whole verifiers file at startup, and an
  unknown ledger version is refused as malformed.
- A value that holds a secret (a minted key, an issued passphrase, an upgrade mode) does not print it.

## What is not promised

- Anything not `public`.
- The text of `description` strings and error messages (their redaction is promised, their wording is not), the backoff constants,
  and timings quoted in the changelog.
- Swift Crypto. No public signature mentions one of its types, so a major version of that dependency is not a major version here.
- The set of cases in the enums that are open: `ConformanceSuite.Requirement`, `ThrottleLedgerConformance.Requirement`,
  ``IdentityEvent/Outcome``, and every nested `Failure`, `Violation` and `Refusal` enum. A minor may add a case.
  **Keep a default clause when you switch over one.**

## What needs which version

**Major (2.0.0):** removing or renaming a public declaration; changing a signature; adding a requirement without a default to a public
protocol; adding a case to an enum that is not on the open list; changing the meaning of a stored byte; raising the minimum platform
(macOS 14, iOS 17, visionOS 1) or the tools version, or dropping Linux; weakening a property in <doc:ThreatModel>; raising a write floor,
unless reads still succeed and the changelog says "breaking for writers".

**Minor:** new types, members and protocol requirements that have a default; a new scheme that is read but not written by default; a new
case in an open enum; raising a dependency's lower bound.

**Patch:** fixes with no signature change, documentation, tests, performance, and anything that makes a file load that was refused.

A symbol is deprecated with `@available(*, deprecated)` for at least one minor before a major removes it.

## Upgrading stored data: the rules

These come from the three releases before 1.0.0 that broke something on purpose.

1. **Reader first, writer later.** A release that adds a scheme or a file version may read it but does not write it by default. It becomes
   the default write at least one minor later, announced in the changelog under "Read this before turning it on".
2. **Rewrites stay opt-in.** ``CredentialStore/resolveVerifying(_:upgrading:)`` with `.rewrite(using:)` is the only path that changes
   stored bytes without an administrator. It does not become a default inside 1.x.
3. **Fail closed on the unknown.** Described above.
4. **Say whether rolling back is safe.** Each minor's changelog says "rolling back to 1.x is safe" or names what makes it not.

## Two things already on disk

- **0.15.0.** A verifiers file holding a `pbkdf2-sha512-c1` digest, written by 0.15.0 or later by issuing, administration or an upgrade,
  cannot be read by a version before 0.15.0, which refuses the whole file. There is no way back below 0.15.0 short of reissuing those
  passphrases.
- **0.16.0.** Before any process asks for a rewrite, every reader and administration tool of that verifiers file must be on 0.16.0 or
  later, which every 1.x is. A binary built earlier takes no lock and can erase an upgrade. Rebuild and redeploy every process that
  reads the directory, then turn rewriting on.
