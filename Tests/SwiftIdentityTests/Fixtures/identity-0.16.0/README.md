An identity directory as SwiftIdentity 0.16.0 wrote it, byte for byte, apart from the starting files.

Made once, on 2026-12-11, by a scratch package depending on a checkout of tag `0.16.0` (revision `937fece`), from a copy of
`../identity-0.14.0/` (`ada`, `lin`, `grace`), run with `SystemRandomNumberGenerator` and a fixed clock of 2026-12-07:

1. `issuePassphrase` for `kim`: a `pbkdf2-sha512-c1` line, the 0.15.0 default.
2. A sign-in of `ada` asking for `.rewrite`: her `pbkdf2-sha256-c1` line became `pbkdf2-sha512-c1` (upgrade on sign-in, 0.16.0).
3. `add` for `svc`, a service with a bearer key; a sign-in with that key from `192.0.2.7` through a `KeyUsageRecorder`, flushed: the
   `keyusage` file.
4. Every administrative write created `verifiers.lock`, empty.

`lin` is left on `pbkdf2-sha256-c1`, as 0.14.0 wrote it. `grace`'s key was not kept. The `*-passphrase.txt` and `svc-key.txt` files hold
secrets made for this fixture; they guard nothing.

`FormatCompatibilityTests` copies these into an owner-only temporary directory (git does not keep the 0600 mode). Do not regenerate
them with the code under test: their worth is that another version wrote them.
