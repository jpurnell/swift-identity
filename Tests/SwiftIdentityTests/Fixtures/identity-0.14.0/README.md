An identity directory as SwiftIdentity 0.14.0 wrote it, byte for byte.

Made once, on 2026-12-08, by a scratch package that resolved `https://github.com/jpurnell/swift-identity.git` at
`exact: "0.14.0"` (revision `a72f04a`) and ran, with `SystemRandomNumberGenerator`:

```swift
let directory = IdentityDirectory(path: out + "/identity", now: { Date(timeIntervalSince1970: 1_796_688_000) })
let ada = try directory.issuePassphrase(for: SubjectSpec(id: "ada", kind: .person), using: &generator)
let lin = try directory.issuePassphrase(for: SubjectSpec(id: "lin", kind: .person), using: &generator)
_ = try directory.add(SubjectSpec(id: "grace", kind: .service, attributes: ["site": "north-house"]), using: &generator)
```

`subjects` and `verifiers` are that run's files. The two passphrase lines are `pbkdf2-sha256-c1` at 600,000 rounds, that
version's default. `ada-passphrase.txt` and `lin-passphrase.txt` hold the passphrases it generated; they were made for this
fixture and guard nothing. The bearer key for `grace` was not kept.

The upgrade-on-sign-in tests copy these files into a temporary owner-only directory (git does not keep the 0600 mode) and
sign in against the copy. Do not regenerate them with the code under test: their worth is that another version wrote them.
