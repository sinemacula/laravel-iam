# Changelog

## [0.9.1](https://github.com/sinemacula/laravel-iam/compare/v0.9.0...v0.9.1) (2027-01-02)


### Bug Fixes

* require laravel-authorization 0.11 ([#282](https://github.com/sinemacula/laravel-iam/issues/282)) ([3f25540](https://github.com/sinemacula/laravel-iam/commit/3f25540da09aeead820cc6f1da34dd92a714a85c))

## [0.9.0](https://github.com/sinemacula/laravel-iam/compare/v0.8.0...v0.9.0) (2026-12-30)


### Features

* let successful token refreshes be left out of the audit trail ([#278](https://github.com/sinemacula/laravel-iam/issues/278)) ([5e01d30](https://github.com/sinemacula/laravel-iam/commit/5e01d3047d30f325cbf2835f991d4fdc556c1c31))
* name the signed-in person on removals a deletion caused ([#280](https://github.com/sinemacula/laravel-iam/issues/280)) ([98fdd6a](https://github.com/sinemacula/laravel-iam/commit/98fdd6a2f92bf326da48b61295e07091d09839cc))
* record password reset requests and deleted MFA data ([#277](https://github.com/sinemacula/laravel-iam/issues/277)) ([bf0d46e](https://github.com/sinemacula/laravel-iam/commit/bf0d46ebeee9ae929e030705520bec084f30733b))


### Bug Fixes

* allow laravel-authentication 0.4 ([#273](https://github.com/sinemacula/laravel-iam/issues/273)) ([e89ae5c](https://github.com/sinemacula/laravel-iam/commit/e89ae5c3cc44037c19baa16e9e2b812b00a3ac64))
* allow laravel-authorization 0.9 ([#276](https://github.com/sinemacula/laravel-iam/issues/276)) ([d216a13](https://github.com/sinemacula/laravel-iam/commit/d216a1350365e573ab6b34a2f4ab7402f2bbc558))


### Performance Improvements

* look an audited operation's tenant up once ([#275](https://github.com/sinemacula/laravel-iam/issues/275)) ([cae3298](https://github.com/sinemacula/laravel-iam/commit/cae32983c05f4544fddbd2aa3b2574db524ab3a5))

## [0.8.0](https://github.com/sinemacula/laravel-iam/compare/v0.7.3...v0.8.0) (2026-12-28)


### Features

* carry laravel-authentication's reason on a refused sign-in or step-up ([#269](https://github.com/sinemacula/laravel-iam/issues/269)) ([4d79156](https://github.com/sinemacula/laravel-iam/commit/4d7915679aec0d964cfc162482891d8a67968ddd))

## [0.7.3](https://github.com/sinemacula/laravel-iam/compare/v0.7.2...v0.7.3) (2026-12-27)


### Bug Fixes

* require laravel-mfa 0.8 and laravel-authorization 0.8 ([#267](https://github.com/sinemacula/laravel-iam/issues/267)) ([2202a97](https://github.com/sinemacula/laravel-iam/commit/2202a977a3e1ca87cbac68d3ad3e0ddf190e9059))

## [0.7.2](https://github.com/sinemacula/laravel-iam/compare/v0.7.1...v0.7.2) (2026-12-26)


### Bug Fixes

* let test callers sign in on a guard with a refresh cookie ([#264](https://github.com/sinemacula/laravel-iam/issues/264)) ([b2739b4](https://github.com/sinemacula/laravel-iam/commit/b2739b499bb682469f2eb6f76028003faee61a0f))

## [0.7.1](https://github.com/sinemacula/laravel-iam/compare/v0.7.0...v0.7.1) (2026-12-26)


### Bug Fixes

* allow laravel-authorization 0.6 and require laravel-sso 0.2.2 ([#260](https://github.com/sinemacula/laravel-iam/issues/260)) ([37adf53](https://github.com/sinemacula/laravel-iam/commit/37adf534867a42d078ff4a4b8541c71305c69b57))
* ask for a step-up when an application renders every exception itself ([#261](https://github.com/sinemacula/laravel-iam/issues/261)) ([77bbef3](https://github.com/sinemacula/laravel-iam/commit/77bbef354a2e8f691f9fdb47bb2ae41eb85bac9e))
* require laravel-authorization 0.7 ([#263](https://github.com/sinemacula/laravel-iam/issues/263)) ([c507d71](https://github.com/sinemacula/laravel-iam/commit/c507d718b482cdd600f5975b2e622945afde924c))

## [0.7.0](https://github.com/sinemacula/laravel-iam/compare/v0.6.0...v0.7.0) (2026-12-22)


### Features

* keep a person's last factor for every application that requires one ([#258](https://github.com/sinemacula/laravel-iam/issues/258)) ([f5ba331](https://github.com/sinemacula/laravel-iam/commit/f5ba331f5b296a36f2169433260b43870e590def))

## [0.6.0](https://github.com/sinemacula/laravel-iam/compare/v0.5.2...v0.6.0) (2026-12-22)


### Features

* translate the unrestricted requirement part, on authorization 0.5 ([#256](https://github.com/sinemacula/laravel-iam/issues/256)) ([074a860](https://github.com/sinemacula/laravel-iam/commit/074a860bc45f704de9f5f6a9c79de7e3dd5afb24))

## [0.5.2](https://github.com/sinemacula/laravel-iam/compare/v0.5.1...v0.5.2) (2026-12-18)


### Bug Fixes

* allow laravel-authorization 0.4 ([#254](https://github.com/sinemacula/laravel-iam/issues/254)) ([0ad8db5](https://github.com/sinemacula/laravel-iam/commit/0ad8db5c95851ea41c14ec16278459ef70920ddc))

## [0.5.1](https://github.com/sinemacula/laravel-iam/compare/v0.5.0...v0.5.1) (2026-12-16)


### Bug Fixes

* require laravel-sso 0.2.1 ([#251](https://github.com/sinemacula/laravel-iam/issues/251)) ([1bdc794](https://github.com/sinemacula/laravel-iam/commit/1bdc79429c7d7a99f3c1b4ed82f065d2b743a57e))

## [0.5.0](https://github.com/sinemacula/laravel-iam/compare/v0.4.0...v0.5.0) (2026-12-10)


### Features

* build on authorization 0.3 ([#248](https://github.com/sinemacula/laravel-iam/issues/248)) ([396d333](https://github.com/sinemacula/laravel-iam/commit/396d3334d2cfd376b2c46ed75cdf0d1828f6d5e9))

## [0.4.0](https://github.com/sinemacula/laravel-iam/compare/v0.3.0...v0.4.0) (2026-12-08)


### Features

* build on MFA 0.6 ([#246](https://github.com/sinemacula/laravel-iam/issues/246)) ([197951e](https://github.com/sinemacula/laravel-iam/commit/197951e7944c4e8a3ca1958c490b41d7eff47b55))

## [0.3.0](https://github.com/sinemacula/laravel-iam/compare/v0.2.0...v0.3.0) (2026-12-03)


### Features

* refuse a code a pending sign-in does not allow as action_not_allowed, on MFA 0.5 ([#237](https://github.com/sinemacula/laravel-iam/issues/237)) ([d40c5aa](https://github.com/sinemacula/laravel-iam/commit/d40c5aa1a896a495ef55a38c0160724b12ee8783))

## [0.2.0](https://github.com/sinemacula/laravel-iam/compare/v0.1.0...v0.2.0) (2026-12-02)


### Features

* build MFA's caller for a pending sign-in from its credential ([#233](https://github.com/sinemacula/laravel-iam/issues/233)) ([cea8f45](https://github.com/sinemacula/laravel-iam/commit/cea8f459ba40c5cb2774bd9407e2152a7f72a0a9))
* build on authentication 0.3, MFA 0.3 and authorization 0.2 ([#235](https://github.com/sinemacula/laravel-iam/issues/235)) ([92f9c64](https://github.com/sinemacula/laravel-iam/commit/92f9c647d741f913b97c88093fcbedc4ae9cceb8))
* carry the unrestricted requirement between authentication and MFA ([#230](https://github.com/sinemacula/laravel-iam/issues/230)) ([cfb117e](https://github.com/sinemacula/laravel-iam/commit/cfb117e10a51bde420b2f31706595b1fcf5987d2))
* name the credential a passkey response is from, on MFA 0.4 ([#236](https://github.com/sinemacula/laravel-iam/issues/236)) ([08c6648](https://github.com/sinemacula/laravel-iam/commit/08c6648a263892f932e8ba5a70002a351c6138aa))
* refuse a first factor through a connection the tenant does not trust ([#232](https://github.com/sinemacula/laravel-iam/issues/232)) ([02829d6](https://github.com/sinemacula/laravel-iam/commit/02829d6fe7a8413ad41796bae1f409426a3c919a))


### Bug Fixes

* hold each member package to its 0.x minor ([#234](https://github.com/sinemacula/laravel-iam/issues/234)) ([51ee5b9](https://github.com/sinemacula/laravel-iam/commit/51ee5b9b58f9a9436fad33c499aabfeb965a1ec3))

## 0.1.0 (2026-11-21)

First release. Identity and access management for Laravel: installs the authentication, authorization, MFA, SSO and
audit log packages and binds them together, translating between their shapes, mapping their events to the audit trail
and checking that the whole is configured safely.

### Features

* one `composer require` for the five member packages
* a shared storage connection, so a change that spans members commits or rolls back as one, with retries on concurrency failures and worker state reset between units of work
* laravel-authentication's sessions behind laravel-mfa's proof store, session transitions, factor change gates and code challenges
* sessions started with a first factor, and SSO links confirmed from MFA proofs and recovery sessions
* authorization decided for the suite's caller, its proofs and its credential scopes, with MFA requirements on permissions
* tenant grants, scopes, the tenant tree, group-to-role mapping and cache invalidation wired into laravel-authorization
* the tenant authentication policy answered from SSO's enforcement and MFA's tenant requirement
* SSO handoffs redeemed through laravel-authentication, with linking, just-in-time provisioning and session revocation
* MFA codes delivered through laravel-authentication's code sender, and passkeys shared between authentication and MFA
* an audit trail of the authentication, authorization, MFA and SSO events, with access to it decided by authorization
* `iam:install`, `iam:check` across every member, and the members' scheduled work
* acting as a signed-in caller across the suite in one call for tests, and guides with example route layouts
