import Foundation

/// Resolves several credentials and requires that they prove one subject.
///
/// ## The rules
///
/// - Every credential must resolve, and all to the same ``Subject/id``. One refusal refuses the
///   whole set.
/// - A subject mismatch is refused **and audited**: two valid credentials for two people,
///   presented together, is an attack signal, not an accident.
/// - Assurance is computed, never declared. Multi-factor needs two *distinct* factor classes, so
///   two passphrases are still single-factor. Phishing-resistant additionally needs one
///   credential whose kind says so.
///
/// ## Several authenticators at the ceiling
///
/// Every credential in a set is checked, even after one is refused, so each throttled one is
/// counted for the attempt it was part of. Then, if any of them is disabled, all of them are
/// (§3.2.2: "both authenticators SHALL be disabled"), through ``FailureThrottle/disableTogether(_:)``.
/// That needs the `throttle` the stores share, and stores that say which key each credential
/// counts under (``ThrottlingCredentialStore``).
///
/// ## Multi-step methods
///
/// A passkey assertion answers a challenge the server issued first. The method's package issues
/// and remembers the challenge, and what reaches this type is the finished assertion: one
/// credential, resolved like any other. So this stays a struct; what varies between deployments
/// is the stores it's given.
public struct Authenticator: Sendable {
    private let stores: [any CredentialStore]
    private let audit: (any IdentityAudit)?
    private let now: @Sendable () -> Date
    private let throttle: FailureThrottle?

    /// An authenticator over `stores`.
    ///
    /// - Parameters:
    ///   - stores: Asked in order. The first that recognizes a credential answers for it: any
    ///     answer but ``IdentityEvent/Outcome/unknown`` counts as recognizing it.
    ///   - audit: Where a subject mismatch is recorded. Each store audits its own resolutions.
    ///   - now: The clock, injected so this package reads none.
    ///   - throttle: The throttle the stores count failures in, so authenticators presented
    ///     together are disabled together. Nil when no store throttles.
    public init(
        stores: [any CredentialStore], audit: (any IdentityAudit)?, now: @escaping @Sendable () -> Date,
        throttle: FailureThrottle? = nil
    ) {
        self.stores = stores
        self.audit = audit
        self.now = now
        self.throttle = throttle
    }

    /// For the service: the outcome, including why it was refused.
    ///
    /// - Parameter credentials: Everything presented, in order.
    /// - Returns: The authentication, or the reason it was refused.
    public func authenticate(_ credentials: [any Credential]) async -> AuthenticationResolution {
        await authenticate(credentials, reporting: false).0
    }

    /// For the service: the outcome, and what was found or done about each passphrase digest.
    ///
    /// The same rules as ``authenticate(_:)``, and the same answer. In addition each store is
    /// asked, with ``PassphraseUpgradeMode/report``, whether the digest it verified against is one
    /// its deployment no longer writes.
    ///
    /// **Nothing is written unless the whole set authenticated.** Only then, and only if `mode`
    /// rewrites, is each credential reported as needing an upgrade presented again to the store
    /// that answered for it, with `mode`. A right passphrase beside a wrong second factor is
    /// refused in the time a wrong passphrase takes. The store verifies the passphrase a second
    /// time to upgrade it, so it never writes for something it didn't itself just verify; that
    /// costs one more derivation, once per subject. The audit still holds one `verified` event
    /// for the sign-in: the second presentation is marked (``PassphraseUpgradeMode/isFollowUp``)
    /// and a store records nothing for it but the upgrade itself.
    ///
    /// **Every reader and every administration tool of the stores' files must be on 0.16.0 or
    /// later before any process asks for a rewrite**; see ``PassphraseUpgradeMode``.
    ///
    /// One mode carries one salt. A set holding two passphrases that both need upgrading would
    /// salt both replacements alike; present one passphrase per sign-in.
    ///
    /// ```swift
    /// func signIn(_ credentials: [any Credential], with authenticator: Authenticator) async -> Authentication? {
    ///     var generator = SystemRandomNumberGenerator()
    ///     let (resolution, upgrades) = await authenticator.authenticate(
    ///         credentials, upgrading: .rewrite(using: &generator))
    ///     for case .failed(let mark, let reason) in upgrades {
    ///         print("\(mark.subjectID) stays on \(mark.from): \(reason)")
    ///     }
    ///     guard case .authenticated(let authentication) = resolution else { return nil }
    ///     return authentication
    /// }
    /// ```
    ///
    /// - Parameters:
    ///   - credentials: Everything presented, in order.
    ///   - mode: ``PassphraseUpgradeMode/report``, or a rewrite made for this one sign-in.
    /// - Returns: The authentication or the reason it was refused, and one ``PassphraseUpgrade``
    ///   per credential, in order; none when the set was refused.
    public func authenticate(
        _ credentials: [any Credential], upgrading mode: PassphraseUpgradeMode
    ) async -> (AuthenticationResolution, upgrades: [PassphraseUpgrade]) {
        let (resolution, answers) = await authenticate(credentials, reporting: true)
        guard case .authenticated = resolution else { return (resolution, upgrades: []) }
        var upgrades: [PassphraseUpgrade] = []
        for (credential, answer) in zip(credentials, answers) {
            guard mode.writes, case .needed = answer.upgrade, let store = answer.store else {
                upgrades.append(answer.upgrade)
                continue
            }
            let (again, _, upgrade) = await store.resolveVerifying(credential, upgrading: mode.followingUp())
            // Refused the second time (the throttle's ledger, say): nothing was written, and it still needs upgrading.
            if case .verified = again { upgrades.append(upgrade) } else { upgrades.append(answer.upgrade) }
        }
        return (resolution, upgrades: upgrades)
    }

    /// What one credential's store said about upgrading it, and which store that was.
    private struct UpgradeAnswer {
        let upgrade: PassphraseUpgrade
        let store: (any CredentialStore)?
    }

    /// ``authenticate(_:)``, asking each store about upgrades too when `reporting`.
    private func authenticate(
        _ credentials: [any Credential], reporting: Bool
    ) async -> (AuthenticationResolution, [UpgradeAnswer]) {
        guard !credentials.isEmpty else { return (.refused(.unknown), []) }

        var subjects: [Subject] = []
        var factors: [VerifiedFactor] = []
        var refusal: IdentityEvent.Outcome?
        var keys: [ThrottleKey] = []
        var answers: [UpgradeAnswer] = []
        // All of them, not stopping at the first refusal: each throttled one must be counted for
        // the attempt it was part of, or a guesser could shield one authenticator behind another.
        for credential in credentials {
            let (resolution, algorithm, key, answer) = await resolve(credential, reporting: reporting)
            answers.append(answer)
            if let key { keys.append(key) }
            switch resolution {
            case .verified(let subject): subjects.append(subject)
            case .refused(let outcome): refusal = refusal ?? outcome
            }
            factors.append(VerifiedFactor(
                kind: credential.kindName, factorClass: credential.factorClassValue, algorithm: algorithm
            ))
        }
        if let throttle, keys.count > 1 {
            _ = await throttle.disableTogether(keys)
        }
        if let refusal { return (.refused(refusal), answers) }

        guard let subject = subjects.first, subjects.allSatisfy({ $0.id == subject.id }) else {
            await audit?.record(IdentityEvent(
                outcome: .subjectMismatch, subjectID: nil,
                credentialKind: credentials.map(\.kindName).joined(separator: "+"), at: now()
            ))
            return (.refused(.subjectMismatch), answers)
        }

        let assurance = Self.assurance(factors: factors, credentials: credentials)
        let authentication = Authentication(subject: subject, factors: factors, assurance: assurance, at: now())
        return (.authenticated(authentication), answers)
    }

    /// The first store's answer that isn't "unknown", or unknown; and the throttle key the
    /// credential was counted under, by the first store that throttles it.
    private func resolve(
        _ credential: any Credential, reporting: Bool
    ) async -> (Resolution, String?, ThrottleKey?, UpgradeAnswer) {
        var key: ThrottleKey?
        for store in stores {
            let resolution: Resolution
            let algorithm: String?
            var upgrade = PassphraseUpgrade.notNeeded
            if reporting {
                (resolution, algorithm, upgrade) = await store.resolveVerifying(credential, upgrading: .report)
            } else {
                (resolution, algorithm) = await store.resolveVerifying(credential)
            }
            if key == nil, let throttling = store as? any ThrottlingCredentialStore {
                key = await throttling.throttleKey(for: credential)
            }
            if resolution != .refused(.unknown) {
                return (resolution, algorithm, key, UpgradeAnswer(upgrade: upgrade, store: store))
            }
        }
        return (.refused(.unknown), nil, key, UpgradeAnswer(upgrade: .notNeeded, store: nil))
    }

    /// Distinct factor classes decide multi-factor; one phishing-resistant kind lifts it further.
    static func assurance(factors: [VerifiedFactor], credentials: [any Credential]) -> Assurance {
        guard Set(factors.map(\.factorClass)).count >= 2 else { return .singleFactor }
        return credentials.contains(where: \.isPhishingResistantValue) ? .phishingResistant : .multiFactor
    }
}

extension Authenticator {
    /// For the caller: an ``Authentication`` or nothing.
    ///
    /// In an extension, so it's statically dispatched and can't be overridden to leak a reason,
    /// the same construction as ``CredentialStore/subject(for:)``.
    ///
    /// - Parameter credentials: Everything presented.
    /// - Returns: The authentication, or nil.
    public func authentication(for credentials: [any Credential]) async -> Authentication? {
        guard case .authenticated(let authentication) = await authenticate(credentials) else { return nil }
        return authentication
    }
}
