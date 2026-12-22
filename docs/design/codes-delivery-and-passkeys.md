# Codes, Delivery and Passkeys

## Purpose

How the package joins `laravel-authentication` and `laravel-mfa` for code challenges, code delivery, passkeys as
factors and the context MFA reads. The other MFA seams and the lock order are in `authentication-and-mfa.md`.

## Seams

All rows are transient, replace only their member's default, and are on while `iam.adapters.mfa` is.

| Member seam                | Adapter                       | Member default                | Table          |
| -------------------------- | ----------------------------- | ----------------------------- | -------------- |
| MFA `ChallengeGateway`     | `ChallengeGatewayAdapter`     | `PackageChallengeGateway`     | `MfaSeams`     |
| AUTH `FactorCodeCounters`  | `FactorCodeCountersAdapter`   | `RefuseFactorCodes`           | `MfaSeams`     |
| MFA `SmsSender`            | `CodeSenderAdapter`           | `NullSmsSender`               | `MfaSeams`     |
| MFA `EmailSender`          | `CodeSenderAdapter`           | `NullEmailSender`             | `MfaSeams`     |
| MFA `PasskeyGateway`       | `PasskeyGatewayAdapter`       | `UnavailablePasskeyGateway`   | `PasskeySeams` |
| AUTH `PasskeyFactorGate`   | `PasskeyFactorGateAdapter`    | `NoPasskeyFactors`            | `PasskeySeams` |
| MFA `EventContextResolver` | `EventContextResolverAdapter` | `DefaultEventContextResolver` | `ContextSeams` |
| MFA `ActiveTenantResolver` | `ActiveTenantResolverAdapter` | `NoActiveTenant`              | `ContextSeams` |
| MFA `SubjectTypeResolver`  | `SubjectTypeResolverAdapter`  | `IdentityContractSubjectType` | `ContextSeams` |
| MFA `ActiveStateResolver`  | `ActiveStateResolverAdapter`  | `IdentityContractActiveState` | `ContextSeams` |
| MFA `ApplicationResolver`  | `ApplicationResolverAdapter`  | none (while unbound)          | `ContextSeams` |
| MFA `LastFactorPolicy`     | `LastFactorPolicyAdapter`     | `RequiredFactorPolicy`        | `ContextSeams` |

- The passkey gateway is bound only while an MFA application offers the `passkey` type.
- The passkey factor gate is mandatory and bound whenever the switch is on. A passkey enrolled as a factor stays one
  after the type is withdrawn, and on `NoPasskeyFactors` removing it would leave its factor standing.
- The active tenant resolver is mandatory while SSO's enforcement is on or the application binds MFA's tenant
  requirement; otherwise no tenant's requirement reaches MFA.
- The last-factor policy asks the application's `MfaRequirements`, since no member knows both a person's applications and
  their tenants, and one answer for all of them keeps the query count flat. Unbound, it leaves the decision to MFA's
  policy only while that policy sees everything, and throws otherwise rather than let a needed factor go. It takes no
  lock against a requirement added meanwhile: that ends as one added just after the removal does, enforced at admission.

## Decisions

- Codes for every factor whose driver's channel kind is `sms` or `email` are sent and checked through
  `Auth::codes()`'s factor codes; any other kind, and a `reauthenticate` binding, is `not_accepted`. An application that
  wants MFA's own challenges rebinds `ChallengeGateway`.
- A send or check by a pending caller whose session does not allow the action is `action_not_allowed`, whatever
  factor it names. One for a binding that is not the caller's own (another application, identity or sign-in, or a
  caller who is nobody) is `not_found`. Both are uncounted and answered before authentication is asked, as MFA's own
  gateway answers them.
- The factor code binding names the factor by id and its own channel and destination. An enrolment's grant is the
  pending factor's id, since MFA never hands its grant out.
- `FactorCodeCountersAdapter` answers authentication's counters with MFA's `ChallengeCounters`, inside
  authentication's transaction. A binding whose channel is not the factor's own is `not_found` without asking MFA, so no
  code goes to another number or address. MFA judges the caller the challenge gateway kept beside the binding; a binding
  the gateway did not make is judged as its identity, on the client authentication hands the counters.
- `Mfa\FactorCodeCallers` keeps that caller, since the counters receive the binding and the client but not the caller,
  and a pending session cannot be read without its credential.
- Outcomes: authentication's `invalid` (a wrong or malformed code) is MFA's counted `invalid_code`, since only a counted
  failure keeps its count when a refusal rolls back. `not_found` stays `not_found` and `replayed` stays `replayed`;
  `used` (another code at a used challenge, or an ended one) is an uncounted `invalid_code`; `expired` and `exhausted`
  are `expired`; `locked` and `rate_limited` are `locked`. A send that is `rate_limited` or `deliveries_exhausted` is
  `sending_capped`. A wrong code that caused a lockout is answered locked until it ends.
- Delivery: MFA's SMS and email senders forward each `CodeMessage` to the application's `OneTimeCodeSender` as a
  `OneTimeCodeMessage` with purpose `enrollment` or `mfa`, the factor's driver's channel kind (`sms` or `email`) as the
  type, MFA's purpose as the proof purpose and the factor's id. The package composes no text and queues nothing.
  MFA's configuration check builds its senders, so a request or a worker is refused, and `iam:check` fails, until a
  `OneTimeCodeSender` is bound.
- Passkey ceremonies run through `laravel-authentication`'s `factorOptions()` and `verifyFactor()` on the binding's
  guard. A request allowing none of the identity's passkeys is refused, since the browser would offer any credential it
  holds. `passkey_challenge_used` is `replayed`, `passkey_challenge_expired` and `passkey_challenge_invalid` are
  `expired`, and every other failure is `invalid_code`.
- A response is `{challenge, credential}`: the challenge id authentication's options carry and the browser's credential,
  as an array or JSON. `credentialIdOf()` names the credential by its `id`, refusing one whose `rawId` disagrees and
  JSON deeper than authentication parses, without verifying anything, so MFA can pick the factor that answered a
  ceremony for any passkey.
- Before enrolment-bound registration options are issued, the passkey factor gate asks MFA's
  `PasskeyChangeGate::authorizing()` whether the caller may register a passkey factor, with the same checks as
  registration, and answers when that authority ends, so the options expire with it. An authority ending within
  `PasskeyFactorGate::MIN_REGISTRATION_SECONDS` is refused, so no credential is created that registration would refuse.
  The check is best effort: registration checks again.
- The passkey factor gate calls MFA's `PasskeyChangeGate` inside authentication's passkey transaction, before the
  passkey row is written or deleted, so a passkey and its factor never part. A registration with no binding stays a
  sign-in passkey; one bound for anything but enrolment is refused. A bootstrap enrolment on a pending sign-in is
  completed through the pending completion in the same change.
- Context resolvers read what MFA hands them, or the guard's validated session, never `Auth::caller()`, a request or a
  claim:
  - the application is the guard MFA names, else the default guard;
  - the active tenant is the validated session's `tenant_id`, only for the identity that session serves, and none
    before the session exists, since authentication asks MFA's requirement during sign-in;
  - an event's context names the session, principal and tenant only when the sign-in MFA names is the identity's on
    that guard, and never throws;
  - a `MachineIdentity` is never a person;
  - an identity authentication can deactivate is active as `ActivationPolicy::isActive()` says, read on the primary.

## Invariants

- A challenge takes MFA's identity state, then its factors, then the session row, then authentication's `rate_limits`
  rows, then the `one_time_codes` row. Every path holds the identity state first, so none deadlock.
- The code limit rows are written inside MFA's transaction, so a refused check commits its count.
- A passkey registration or removal takes MFA's identity state and factors, and the session row for a transition or a
  revocation, before the passkey row.
- Each code send and check is handed the caller's client, so authentication's limits and events are the caller's.
