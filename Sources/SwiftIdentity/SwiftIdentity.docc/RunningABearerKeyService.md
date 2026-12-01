# Running a bearer-key service

Keep a service's API keys in the two files ``FileCredentialStore`` reads, and add, rotate and revoke them while it runs.

## Overview

A service that authenticates callers by a generated key needs four things besides checking the key: a way to *make* one, a way to *replace* one without an outage, a way to *stop* one at once, and a way to *notice* a key that should never be used. ``IdentityDirectory`` and ``ReloadingCredentialStore`` are those, on the files the store already reads.

The files hold digests only. A key is shown once, when it is minted.

### Making and rotating keys

``IdentityDirectory/create(first:using:)`` makes the directory (owner-only) with a first subject and its first key; ``IdentityDirectory/add(_:using:)`` adds another subject. Each returns a ``MintedKey``: hand its `key` to whoever needs it, once, and keep nothing. Neither description of the type prints it. These take the random number generator as a parameter: a service passes `SystemRandomNumberGenerator()` once, at its own entry point, and a test passes a seeded one.

If the keys already exist and cannot change (an app built with one), ``IdentityDirectory/adopt(_:key:)`` adds the subject with that key, keeping only its digest, so a service can move to these files without rebuilding what carries the key.

To **rotate**, add a second key to the subject with ``IdentityDirectory/addKey(for:expires:details:using:)``. Both verify. Give the new key to the client, let the old one expire (or revoke it with ``IdentityDirectory/revokeKey(digestPrefix:by:)``) once nothing presents it. No request fails in between.

### Stopping a key, and catching one that leaked

``IdentityDirectory/revoke(subject:)`` makes every key of a subject refuse. ``IdentityDirectory/setStatus(_:of:)`` with `honeypot` does the same and makes the refusal *reportable*: the caller is told nothing, and the service's audit is told which subject's key was presented. A key known to have leaked, or a decoy planted where a leak would look for it, is a subject with that status.

### Knowing what a key is, and when it was last used

Every key carries metadata on its line in `verifiers`, as a fifth field of `name=value` pairs: when it was made (``KeyMetadata/createdAt``), who made it (``KeyDetails/createdBy``), a ``KeyDetails/label``, a ``KeyDetails/keyClass`` the caller defines (`app`, `internal`, `development`), and the key it replaced (``KeyDetails/rotatedFrom``). Pass a ``KeyDetails`` to ``IdentityDirectory/addKey(for:expires:details:using:)`` or in a ``SubjectSpec``. A label is free text, bounded and checked, and is refused if it contains the key or looks like one. Files written before 0.13.0 load unchanged, and their keys list with no metadata.

``IdentityDirectory/keyMetadata()`` returns a ``KeyMetadata`` for every key: all of the above, its status and revocation mark, its expiry, and its last use. It never holds the key or the whole digest, and neither does its description.

**Revoking a key marks it; it does not delete it.** ``IdentityDirectory/revokeKey(digestPrefix:by:)`` records when and by whom, the key refuses from that moment, and it stays in listings as `revoked`. To delete the line outright use ``IdentityDirectory/removeKey(digestPrefix:)``.

**Last use is counted in memory.** Give the store a ``KeyUsageRecorder`` and call `resolve(_:from:)` with the peer address. Each verified request changes a counter and writes nothing; the recorder writes `keyusage` about once a minute, and at once (at most every few seconds) when a key is seen from a new address. A crash can lose up to a minute of last-used data. Call ``KeyUsageRecorder/flush()`` on a clean shutdown.

### Noticing changes while running

Hold the directory with ``ReloadingCredentialStore`` instead of ``FileCredentialStore``. It looks at the files at most once per interval and adopts a change that loads. **A change that does not load is refused, the last good copy keeps serving, and the refusal is reported once.** The interval bounds how long a revoked key can still verify; ``ReloadingCredentialStore/reload()`` looks at once.

### Why changes are checked first

Every change to the files is loaded through ``FileCredentialStore`` in a staging directory before the live files are replaced, and the live files are replaced atomically. A service therefore cannot be left with files its own reader refuses.

## Topics

### Administering

- ``IdentityDirectory``
- ``SubjectSpec``
- ``SubjectListing``
- ``KeyListing``
- ``AdministrationFailure``
- ``BearerKeyMinter``
- ``MintedKey``

### Reloading

- ``ReloadingCredentialStore``

### Files

- ``SecureIdentityFiles``
