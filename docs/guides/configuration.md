# Configuration

Every key of `config/iam.php`, what it does and what it defaults to. `iam:install` publishes the file
(`php artisan vendor:publish --tag=iam-config` publishes it alone). The members' own keys are in their own guides; this
guide names a member key only where this package reads or writes it.

The file is read as the package registers, before most of the members have merged their own configuration, so set
every key in the configuration file or the environment, never from a service provider. A change takes effect on the
next boot: a deploy, or a restart of every worker (see [Operations](operations.md)).

- [Storage](#storage)
- [Adapters](#adapters)
- [Tenancy](#tenancy)
- [Provisioning](#provisioning)
- [SSO](#sso)
- [Audit](#audit)
- [Transactions](#transactions)
- [Workers](#workers)

## Storage

| Key                      | Default | Environment              | What it does                                                                                                |
|--------------------------|---------|--------------------------|-------------------------------------------------------------------------------------------------------------|
| `iam.storage.connection` | `null`  | `IAM_STORAGE_CONNECTION` | The one connection the tables of authentication, authorization, MFA and SSO live on; `null` is the default. |

The connection is written into `authentication.storage.connection`, `mfa.storage.connection`,
`sso.storage.connection` and `laravel-authorization`'s `authorization.connection` (`AUTHORIZATION_DB_CONNECTION`)
wherever a member leaves its own key unset, so a change that spans members, a grant made with a provisioned membership
among them, runs in one transaction. A member key that names another connection refuses boot with
`StorageConnectionMismatchException`: unset the member's key, or set it to the same connection. `laravel-audit-log` may
keep its own connection; `iam:check` notes it. SSO's attempt counters need a connection of their own,
`sso.rate_limits.connection`, so a refused redemption's rollback does not take back its attempt (see
[The storage connection](installation.md#the-storage-connection)).

Your identity models, and every principal model your guards resolve, must live on this connection too, or a sign-in
and the session it writes cannot commit together. `iam:check` checks the identity models of every `jwt` and `api_key`
guard; it cannot see your principal models, so set their `$connection` (or leave it unset, on the default connection)
yourself.

Keep it fixed while the application runs: moving the tables is a deploy, with a migration and a restart of every
worker.

## Adapters

| Key                          | Default | Environment                  | What it does                                                                                                                                                                                                                                        |
|------------------------------|---------|------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `iam.adapters.mfa`           | `true`  | `IAM_ADAPTERS_MFA`           | Binds `laravel-authentication` and MFA through each other's seams, passkeys and MFA's context, and, with `iam.adapters.sso` off, a tenant authentication policy carrying only your MFA tenant requirement.                                          |
| `iam.adapters.sso`           | `true`  | `IAM_ADAPTERS_SSO`           | Binds `laravel-authentication` and SSO, the tenant authentication policy, and the membership and tree seams.                                                                                                                                        |
| `iam.adapters.authorization` | `true`  | `IAM_ADAPTERS_AUTHORIZATION` | Binds `laravel-authorization` to the other members: its subject, context, requirement checker and session policy, the access seams, its identity directory and grant hook, and audit-log's access policy, and renders its step-up refusal as MFA's. |

Each is read leniently, as the members read a switch an environment variable fills: `false`, `0`, `off` and `no`
turn one off, and anything else, an empty value included, leaves it on. Every seam each one binds, and what turning it
off leaves undone, is in [Bindings](bindings.md). Turn one off only to bind every one of its seams yourself:
`iam:check` still holds you to the mandatory ones.

SSO's freshness judges only the caller SSO is handed. Hand a call into SSO that asks for freshness (a management
helper, the start of a link flow) the caller it runs for, as SSO names it:

```php
use Illuminate\Auth\AuthenticationException;
use SineMacula\Laravel\Authentication\Facades\Auth;
use SineMacula\Laravel\Iam\Facades\Iam;
use SineMacula\Laravel\Sso\Domains\DomainService;

$caller = Auth::caller() ?? throw new AuthenticationException;

$result = app(DomainService::class)
    ->remove($tenantId, $connectionId, $domain, $client, Iam::callers()->of($caller));
```

Without it, SSO judges no session fresh and refuses with `freshness_required`. Only the session the caller's access
credential holds, of the caller's own guard and identity, is judged: a refresh or pending credential is `stale`. Call
`Iam::callers()->of()` with no transaction open on the storage connection: a caller named inside one carries no
session, so it is `stale`. See [Authentication and SSO](authentication-and-sso.md#ssos-own-calls-that-ask-for-freshness).

## Tenancy

Tenancy has no keys. Bind your memberships, `SineMacula\Laravel\Iam\Contracts\Memberships`, in a service provider's
`register()`, and laravel-mfa's `TenantRequirement` for the tenant MFA requirement (see [Provisioning and
tenancy](provisioning-and-tenancy.md#the-tenant-mfa-requirement)).

- The memberships answer SSO's tenant membership, link eligibility and the membership half of its principal scope.
  Bind none and SSO's defaults stay: no membership, no `link`, no linking by a verified domain.
- The tenant tree is `laravel-authorization`'s (`authorization.tenant_tree`); this package reads it for SSO's
  enforcement inheritance and the tree changes (see [Provisioning and
  tenancy](provisioning-and-tenancy.md#the-tenant-tree)). A tree needs a tenant resolver, which `iam:check` requires.

Report every change to a tenant's answer ([Provisioning and
tenancy](provisioning-and-tenancy.md#the-tenant-mfa-requirement)), every move in the tree ([Provisioning and
tenancy](provisioning-and-tenancy.md#the-tenant-tree)) and every exemption your `EnforcementExemption` grants or
withdraws ([Authentication and SSO](authentication-and-sso.md#the-tenant-policy)), or sessions that no longer meet the
answer keep acting in the tenant.

## Provisioning

| Key                           | Default | Environment | What it does                                                                                                                                         |
|-------------------------------|---------|-------------|------------------------------------------------------------------------------------------------------------------------------------------------------|
| `iam.provisioning.groups.map` | `[]`    | None        | While no `Iam\Contracts\GroupMapping` is bound, each group name mapped to a role's name or a list of them, granted in the connection's tenant alone. |

Bind your provisioner, `Iam\Contracts\Provisioner`, in the container; bind none and provisioning is off: a sign-in
through SSO that resolves to no identity ends as SSO's `unlinked`. Bind `Iam\Contracts\GroupMapping` to map groups
yourself, and `Iam\Contracts\GroupResync` (`Iam\Provisioning\MappedGroupResync`, say) to re-sync them at later
sign-ins. Classes are named relative to `SineMacula\Laravel\`. What the provisioner is asked, and in which transaction,
is in [Provisioning and tenancy](provisioning-and-tenancy.md).

The roles the groups map to are granted to the new identity in the provisioning's transaction, never beyond the
connection's tenant; a role that does not exist, or a mapping that throws, rolls the provisioning back. A map that is
no map of group names to role names fails closed. Mapping and re-syncing groups is in
[Provisioning and tenancy](provisioning-and-tenancy.md#group-mapping).

## SSO

| Key                | Default | Environment        | What it does                                                                         |
|--------------------|---------|--------------------|--------------------------------------------------------------------------------------|
| `iam.sso.evidence` | `false` | `IAM_SSO_EVIDENCE` | Binds SSO's per-connection evidence policy, `Sso\Evidence\ConnectionEvidencePolicy`. |

`iam.sso.evidence` is read strictly: only `true` (as a boolean or as text, `1`, `on` or `yes`) turns it on. It applies
only while `iam.adapters.sso` is on, and never replaces an evidence policy you bound yourself. The evidence SSO accepts
is only the first of two gates; what it satisfies is MFA's combination policy's to decide. Read
[MFA and SSO](mfa-and-sso.md) before you turn it on.

SSO's own mapping of a provider's attributes (`sso.mapping.custom_attributes`) and its routes are SSO's keys, not this
package's: see [laravel-sso: managing connections][sso-custom-attributes] and
[An example application](example-application.md).

## Audit

| Key                   | Default | Environment           | What it does                                                    |
|-----------------------|---------|-----------------------|-----------------------------------------------------------------|
| `iam.audit.mappers`   | `true`  | `IAM_AUDIT_MAPPERS`   | Records the members' events in `laravel-audit-log`.             |
| `iam.audit.refreshes` | `true`  | `IAM_AUDIT_REFRESHES` | Records each successful token refresh; a refused one always is. |

Both are read leniently, as the adapter switches are, and as the package boots, so a change takes effect on the next
boot. A published `config/iam.php` must hold a key for its environment variable to be read. Turn `mappers` off only to
map the members' events yourself. Whatever they say, `iam:check` requires every `jwt` and `api_key` guard excluded from
audit-log's own capture (`audit-log.capture.laravel.except_guards`), its Gate capture off and
`audit-log.definitions.require_registered` on; `iam:install` lists the first and the last as owed.

The codes, categories, correlation and the events to alert on are in [The audit trail](audit-trail.md).

## Transactions

| Key                         | Default | Environment                | What it does                                                                 |
|-----------------------------|---------|----------------------------|------------------------------------------------------------------------------|
| `iam.transactions.attempts` | `3`     | `IAM_TRANSACTION_ATTEMPTS` | How many times a change that spans members is attempted, the first included. |

At least 1. Only the outermost transaction retries; inside one your application opened, the failure is rethrown for
you to retry. See [Operations](operations.md#retries).

```php
use SineMacula\Laravel\Iam\Facades\Iam;

Iam::transaction(function () use ($tenant): void {
    // Write the tenant's new requirement on the storage connection, then report it:
    Iam::tenantPolicies()->changed($tenant);
});
```

## Workers

| Key                 | Default | Environment         | What it does                                                                                                                                                                                                                         |
|---------------------|---------|---------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `iam.workers.reset` | `true`  | `IAM_WORKERS_RESET` | Flushes every member's request state as each Octane worker starts, and the session before each queued job not on the `sync` connection, which runs inside the request that dispatched it and keeps its signed-in guards and session. |

Read leniently: `false`, `0`, `off` and `no` turn it off, and any other value leaves it on. Turn it off only when your
application performs the same reset itself. Any other long-lived process calls `Iam::resetWorkerState()` between its
units of work; see [Operations](operations.md#workers-and-octane).

[sso-custom-attributes]: https://github.com/sinemacula/laravel-sso/blob/master/docs/guides/managing-connections.md
