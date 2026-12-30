<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Iam\Audit\Mappers;

use SineMacula\Laravel\AuditLog\Contracts\EventMapper;
use SineMacula\Laravel\AuditLog\Records\PendingRecord;
use SineMacula\Laravel\AuditLog\Records\Reference;
use SineMacula\Laravel\Authorization\Contracts\AuthorizationMutation;
use SineMacula\Laravel\Authorization\Enums\MutationOperation;
use SineMacula\Laravel\Authorization\Enums\OperationCause;
use SineMacula\Laravel\Authorization\Evaluation\Enums\DecisionReport;
use SineMacula\Laravel\Authorization\Evaluation\StatementReference;
use SineMacula\Laravel\Authorization\Events\DecisionEvaluated;
use SineMacula\Laravel\Authorization\Events\SystemOverrideUsed;
use SineMacula\Laravel\Authorization\Support\Reference as AuthorizationReference;
use SineMacula\Laravel\Iam\Audit\Correlation;
use SineMacula\Laravel\Iam\Audit\Enums\AuthorizationActivity;
use SineMacula\Laravel\Iam\Audit\OperationTenants;
use SineMacula\Laravel\Iam\Audit\References;
use SineMacula\Laravel\Iam\Authorization\Translation\TenantTranslator;
use SineMacula\Laravel\Iam\Exceptions\UnresolvedReferenceException;

/**
 * Records laravel-authorization's decisions worth keeping and every change.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class AuthorizationEventMapper implements EventMapper
{
    /** @var array<string, \SineMacula\Laravel\Iam\Audit\Enums\AuthorizationActivity> The code of each change, by its operation. */
    private const array CODES = [
        MutationOperation::ROLE_CREATED->value                      => AuthorizationActivity::ROLE_CREATED,
        MutationOperation::ROLE_UPDATED->value                      => AuthorizationActivity::ROLE_UPDATED,
        MutationOperation::ROLE_DELETED->value                      => AuthorizationActivity::ROLE_DELETED,
        MutationOperation::ROLE_EXCLUSION_DECLARED->value           => AuthorizationActivity::ROLE_EXCLUSION_DECLARED,
        MutationOperation::ROLE_EXCLUSION_REMOVED->value            => AuthorizationActivity::ROLE_EXCLUSION_REMOVED,
        MutationOperation::PERMISSION_CREATED->value                => AuthorizationActivity::PERMISSION_CREATED,
        MutationOperation::PERMISSION_UPDATED->value                => AuthorizationActivity::PERMISSION_UPDATED,
        MutationOperation::PERMISSION_DELETED->value                => AuthorizationActivity::PERMISSION_DELETED,
        MutationOperation::POLICY_CREATED->value                    => AuthorizationActivity::POLICY_CREATED,
        MutationOperation::POLICY_UPDATED->value                    => AuthorizationActivity::POLICY_UPDATED,
        MutationOperation::POLICY_DELETED->value                    => AuthorizationActivity::POLICY_DELETED,
        MutationOperation::ROLE_PERMISSION_GRANTED->value           => AuthorizationActivity::PERMISSION_GRANTED,
        MutationOperation::ROLE_PERMISSION_REVOKED->value           => AuthorizationActivity::PERMISSION_REVOKED,
        MutationOperation::ROLE_PERMISSION_EXPIRED->value           => AuthorizationActivity::GRANT_EXPIRED,
        MutationOperation::ROLE_PERMISSION_EXPIRY_CHANGED->value    => AuthorizationActivity::GRANT_EXPIRY_CHANGED,
        MutationOperation::GRANTEE_ROLE_ASSIGNED->value             => AuthorizationActivity::ROLE_ASSIGNED,
        MutationOperation::GRANTEE_ROLE_REVOKED->value              => AuthorizationActivity::ROLE_UNASSIGNED,
        MutationOperation::GRANTEE_ROLE_EXPIRED->value              => AuthorizationActivity::GRANT_EXPIRED,
        MutationOperation::GRANTEE_ROLE_EXPIRY_CHANGED->value       => AuthorizationActivity::GRANT_EXPIRY_CHANGED,
        MutationOperation::GRANTEE_PERMISSION_GRANTED->value        => AuthorizationActivity::PERMISSION_ASSIGNED,
        MutationOperation::GRANTEE_PERMISSION_REVOKED->value        => AuthorizationActivity::PERMISSION_UNASSIGNED,
        MutationOperation::GRANTEE_PERMISSION_EXPIRED->value        => AuthorizationActivity::GRANT_EXPIRED,
        MutationOperation::GRANTEE_PERMISSION_EXPIRY_CHANGED->value => AuthorizationActivity::GRANT_EXPIRY_CHANGED,
        MutationOperation::GRANTEE_POLICY_ATTACHED->value           => AuthorizationActivity::POLICY_ATTACHED,
        MutationOperation::GRANTEE_POLICY_DETACHED->value           => AuthorizationActivity::POLICY_DETACHED,
        MutationOperation::GRANTEE_POLICY_EXPIRED->value            => AuthorizationActivity::GRANT_EXPIRED,
        MutationOperation::GRANTEE_POLICY_EXPIRY_CHANGED->value     => AuthorizationActivity::GRANT_EXPIRY_CHANGED,
        MutationOperation::GRANTEE_BOUNDARY_SET->value              => AuthorizationActivity::BOUNDARY_SET,
        MutationOperation::GRANTEE_BOUNDARY_REMOVED->value          => AuthorizationActivity::BOUNDARY_REMOVED,
        MutationOperation::GUARDRAIL_SET->value                     => AuthorizationActivity::GUARDRAIL_SET,
        MutationOperation::GUARDRAIL_REMOVED->value                 => AuthorizationActivity::GUARDRAIL_REMOVED,
        MutationOperation::RESOURCE_POLICY_ATTACHED->value          => AuthorizationActivity::RESOURCE_POLICY_ATTACHED,
        MutationOperation::RESOURCE_POLICY_DETACHED->value          => AuthorizationActivity::RESOURCE_POLICY_DETACHED,
        MutationOperation::GRANTEE_BREAK_GLASS_ACTIVATED->value     => AuthorizationActivity::BREAK_GLASS_ACTIVATED,
        MutationOperation::GRANTEE_BREAK_GLASS_SURRENDERED->value   => AuthorizationActivity::BREAK_GLASS_SURRENDERED,
        MutationOperation::GRANTEE_BREAK_GLASS_REVOKED->value       => AuthorizationActivity::BREAK_GLASS_REVOKED,
        MutationOperation::GRANTEE_BREAK_GLASS_EXPIRED->value       => AuthorizationActivity::BREAK_GLASS_EXPIRED,
    ];

    /** @var array<string, string> The kind of grant each expiry, or change to one, is about. */
    private const array GRANTS = [
        MutationOperation::GRANTEE_ROLE_EXPIRED->value              => 'role',
        MutationOperation::GRANTEE_ROLE_EXPIRY_CHANGED->value       => 'role',
        MutationOperation::GRANTEE_PERMISSION_EXPIRED->value        => 'permission',
        MutationOperation::GRANTEE_PERMISSION_EXPIRY_CHANGED->value => 'permission',
        MutationOperation::GRANTEE_POLICY_EXPIRED->value            => 'policy',
        MutationOperation::GRANTEE_POLICY_EXPIRY_CHANGED->value     => 'policy',
        MutationOperation::ROLE_PERMISSION_EXPIRED->value           => 'role_permission',
        MutationOperation::ROLE_PERMISSION_EXPIRY_CHANGED->value    => 'role_permission',
    ];

    /** @var array<string, string> The details kept under another name, by that name. */
    private const array RENAMED = [
        'include_subtree'          => 'scope.include_subtree',
        'system'                   => 'is_system',
        'document_version'         => 'document.version',
        'document_digest'          => 'document.digest',
        'previous_document_digest' => 'previous_document.digest',
        'previous_policy'          => 'previous',
    ];

    /**
     * Constructor.
     *
     * @param  \SineMacula\Laravel\Iam\Authorization\Translation\TenantTranslator  $tenants
     * @param  \SineMacula\Laravel\Iam\Audit\OperationTenants  $operations
     */
    public function __construct(

        /** Names a decision's tenant by the identifier the access policy reads it by. */
        private TenantTranslator $tenants,

        /** Names a change's tenant the same way, once per operation. */
        private OperationTenants $operations,
    ) {}

    /**
     * Describe the event on the record, or skip it.
     *
     * @param  object  $event
     * @param  \SineMacula\Laravel\AuditLog\Records\PendingRecord  $record
     * @return ?\SineMacula\Laravel\AuditLog\Records\PendingRecord
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    #[\Override]
    public function map(#[\SensitiveParameter] object $event, #[\SensitiveParameter] PendingRecord $record): ?PendingRecord
    {
        return match (true) {
            $event instanceof DecisionEvaluated     => $this->decision($event, $record),
            $event instanceof AuthorizationMutation => $this->change($event, $record),
            $event instanceof SystemOverrideUsed    => $this->override($event, $record),
            default                                 => null,
        };
    }

    /**
     * Describe a decision worth a record, written once its transaction ends.
     *
     * @param  \SineMacula\Laravel\Authorization\Events\DecisionEvaluated  $event
     * @param  \SineMacula\Laravel\AuditLog\Records\PendingRecord  $record
     * @return ?\SineMacula\Laravel\AuditLog\Records\PendingRecord
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    private function decision(DecisionEvaluated $event, PendingRecord $record): ?PendingRecord
    {
        $code = self::decisionCode($event);

        if ($code === null) {
            return null;
        }

        Snapshot::describe($record->afterTransaction(), $code, self::present([
            'action'      => $event->action,
            'resource'    => $event->resource,
            'application' => $event->application,
            'policies'    => array_map(static fn (StatementReference $statement): string => $statement->toString(), $event->statements),
            'activations' => $event->activations,
            'effect'      => $event->effect->value,
            'reason'      => $event->reason?->value,
        ]));

        self::attributeDecision($record, $event, $code === AuthorizationActivity::ACCESS_PREVIEWED);

        if ($code === AuthorizationActivity::ACCESS_DENIED) {
            $record->denied($event->reason?->value);
        }

        return $record->forTenant($this->tenantOf($event->tenant));
    }

    /**
     * Name a preview's previewer and principal, else the identity as principal.
     *
     * @param  \SineMacula\Laravel\AuditLog\Records\PendingRecord  $record
     * @param  \SineMacula\Laravel\Authorization\Events\DecisionEvaluated  $event
     * @param  bool  $previewed
     * @return void
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    private static function attributeDecision(PendingRecord $record, DecisionEvaluated $event, bool $previewed): void
    {
        $principal = self::reference($event->subject);
        $person    = self::reference($event->identity) ?? $principal;
        $about     = $previewed ? $principal           ?? $person : $person;

        if ($about !== null) {
            $record->on($about);
        }

        if ($previewed) {
            $record->by(self::reference($event->previewer));

            return;
        }

        $record->by($person)->asPrincipal($principal);
    }

    /**
     * The code a decision is recorded under, or null for one not recorded.
     *
     * @param  \SineMacula\Laravel\Authorization\Events\DecisionEvaluated  $event
     * @return ?\SineMacula\Laravel\Iam\Audit\Enums\AuthorizationActivity
     */
    private static function decisionCode(DecisionEvaluated $event): ?AuthorizationActivity
    {
        return match (true) {
            $event->previewer !== null                                     => AuthorizationActivity::ACCESS_PREVIEWED,
            !$event->isAllowed()                                           => AuthorizationActivity::ACCESS_DENIED,
            $event->usedBreakGlass                                         => AuthorizationActivity::BREAK_GLASS_USED,
            $event->reportedBecause() === DecisionReport::SENSITIVE_ACTION => AuthorizationActivity::ACCESS_ALLOWED,
            default                                                        => null,
        };
    }

    /**
     * Describe a change and cover the grantees it altered beyond its subject.
     *
     * @param  \SineMacula\Laravel\Authorization\Contracts\AuthorizationMutation  $event
     * @param  \SineMacula\Laravel\AuditLog\Records\PendingRecord  $record
     * @return ?\SineMacula\Laravel\AuditLog\Records\PendingRecord
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    private function change(AuthorizationMutation $event, PendingRecord $record): ?PendingRecord
    {
        $code = self::CODES[$event->operation()] ?? null;

        if ($code === null) {
            return null;
        }

        Snapshot::describe($record, $code, self::properties($event));

        $about = self::reference($event->subject());

        self::correlate($record, $event->operationId());

        if (!self::isLeftToCaller($event)) {
            self::attribute($record, $event->actor(), $event->actorIdentity());
        }

        $this->place($record, $about, $event->tenant(), $event->operationId());

        $covered = array_filter(
            array_map(self::reference(...), $event->grantees()),
            static fn (?Reference $grantee): bool => $grantee !== null && $grantee->toArray() !== $about?->toArray(),
        );

        return $covered === [] ? $record : $record->covering($covered);
    }

    /**
     * The change's details under the names its code keeps them by.
     *
     * @param  \SineMacula\Laravel\Authorization\Contracts\AuthorizationMutation  $event
     * @return array<string, mixed>
     */
    private static function properties(AuthorizationMutation $event): array
    {
        $details = $event->auditProperties();
        $type    = $details['resource_type'] ?? null;
        $renamed = array_map(static fn (string $key): mixed => $details[$key] ?? null, self::RENAMED);

        return self::present([
            ...$details,
            ...$renamed,
            ...self::call($event->isTrusted(), $event->impersonator()),
            'application'      => $event->application(),
            'grant'            => self::GRANTS[$event->operation()] ?? null,
            'changes'          => self::changedFields($details),
            'resource_type'    => is_string($type) ? References::type($type) : null,
            'grantee_count'    => count($event->grantees()),
            'permission_count' => self::countOf($details['permissions'] ?? null),
            'role_count'       => self::countOf($details['roles'] ?? null),
        ]);
    }

    /**
     * Describe a system record changed through `forceSystem()`.
     *
     * @param  \SineMacula\Laravel\Authorization\Events\SystemOverrideUsed  $event
     * @param  \SineMacula\Laravel\AuditLog\Records\PendingRecord  $record
     * @return \SineMacula\Laravel\AuditLog\Records\PendingRecord
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    private function override(SystemOverrideUsed $event, PendingRecord $record): PendingRecord
    {
        $call = $event->operation;

        Snapshot::describe($record, AuthorizationActivity::SYSTEM_OVERRIDE_USED, self::present([
            ...self::call($call->isTrusted, $call->impersonator),
            'name'                => $event->name,
            'protected_operation' => $event->protectedOperation,
        ]));

        self::correlate($record, $call->id);
        self::attribute($record, $call->actor, $call->identity);

        return $this->place($record, self::reference($event->record), $event->tenant, $call->id);
    }

    /**
     * What a change keeps of its call, null where it names no impersonator.
     *
     * @param  bool  $trusted
     * @param  ?\SineMacula\Laravel\Authorization\Support\Reference  $impersonator
     * @return array{trusted: bool, impersonator_type: ?string, impersonator_id: ?string}
     *
     * @throws \InvalidArgumentException
     */
    private static function call(bool $trusted, ?AuthorizationReference $impersonator): array
    {
        $impersonator = self::reference($impersonator);

        return [
            'trusted'           => $trusted,
            'impersonator_type' => $impersonator?->type,
            'impersonator_id'   => $impersonator?->id,
        ];
    }

    /**
     * Whether the change followed from a deletion and names no one, so its
     * actor is whoever audit-log finds the deletion ran for.
     *
     * @param  \SineMacula\Laravel\Authorization\Contracts\AuthorizationMutation  $event
     * @return bool
     */
    private static function isLeftToCaller(AuthorizationMutation $event): bool
    {
        return $event->cause() === OperationCause::GRANTEE_DELETED
            && $event->isTrusted()
            && $event->actor()         === null
            && $event->actorIdentity() === null;
    }

    /**
     * Correlate the record with its call.
     *
     * @param  \SineMacula\Laravel\AuditLog\Records\PendingRecord  $record
     * @param  string  $operationId
     * @return void
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    private static function correlate(PendingRecord $record, string $operationId): void
    {
        $correlation = Correlation::authorizationOperation($operationId);

        if ($correlation === null) {
            return;
        }

        $record->correlatedWith($correlation);
    }

    /**
     * Name the call's actor, or explicitly no one.
     *
     * @param  \SineMacula\Laravel\AuditLog\Records\PendingRecord  $record
     * @param  ?\SineMacula\Laravel\Authorization\Support\Reference  $actor
     * @param  ?\SineMacula\Laravel\Authorization\Support\Reference  $identity
     * @return void
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    private static function attribute(PendingRecord $record, ?AuthorizationReference $actor, ?AuthorizationReference $identity): void
    {
        $principal = self::reference($actor);
        $person    = self::reference($identity);

        $record->by($person ?? $principal)->asPrincipal($person === null ? null : $principal);
    }

    /**
     * Name what the change is about and the tenant it holds in.
     *
     * @param  \SineMacula\Laravel\AuditLog\Records\PendingRecord  $record
     * @param  ?\SineMacula\Laravel\AuditLog\Records\Reference  $about
     * @param  ?\SineMacula\Laravel\Authorization\Support\Reference  $tenant
     * @param  string  $operationId
     * @return \SineMacula\Laravel\AuditLog\Records\PendingRecord
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    private function place(PendingRecord $record, ?Reference $about, ?AuthorizationReference $tenant, string $operationId): PendingRecord
    {
        if ($about !== null) {
            $record->on($about);
        }

        return $record->forTenant($this->tenantOf($tenant, $operationId));
    }

    /**
     * The tenant's identifier, once its key resolves back to the same tenant.
     *
     * @param  ?\SineMacula\Laravel\Authorization\Support\Reference  $tenant
     * @param  ?string  $operationId
     * @return ?\SineMacula\Laravel\AuditLog\Records\Reference
     *
     * @throws \InvalidArgumentException
     */
    private function tenantOf(?AuthorizationReference $tenant, ?string $operationId = null): ?Reference
    {
        if ($tenant === null) {
            return null;
        }

        try {
            return References::tenant($operationId === null ? $this->tenants->idOf($tenant) : $this->operations->idOf($operationId, $tenant));
        } catch (UnresolvedReferenceException) {
            return null;
        }
    }

    /**
     * The names of the fields an update changed, never their values.
     *
     * @param  array<string, mixed>  $details
     * @return list<string>
     */
    private static function changedFields(array $details): array
    {
        $names = array_map(
            static fn (string $key): string => explode('.', $key)[2],
            preg_grep('/^changes\.[^.]+\.[^.]+/', array_keys($details)) ?: [],
        );

        $names = array_unique($names);

        sort($names, SORT_STRING);

        return $names;
    }

    /**
     * The length of a list detail; null when the event has none.
     *
     * @param  mixed  $list
     * @return ?int
     */
    private static function countOf(mixed $list): ?int
    {
        return is_array($list) ? count($list) : null;
    }

    /**
     * The properties less any that is null.
     *
     * @param  array<string, mixed>  $properties
     * @return array<string, mixed>
     */
    private static function present(array $properties): array
    {
        return array_filter($properties, static fn (mixed $value): bool => $value !== null);
    }

    /**
     * The reference read through the morph map; null for none.
     *
     * @param  ?\SineMacula\Laravel\Authorization\Support\Reference  $reference
     * @return ?\SineMacula\Laravel\AuditLog\Records\Reference
     *
     * @throws \InvalidArgumentException
     */
    private static function reference(?AuthorizationReference $reference): ?Reference
    {
        return $reference === null ? null : References::of($reference->type, $reference->id);
    }
}
