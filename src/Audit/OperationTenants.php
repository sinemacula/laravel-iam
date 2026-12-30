<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Iam\Audit;

use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Iam\Authorization\Translation\TenantTranslator;

/**
 * The tenant ids of a `laravel-authorization` operation's records, each looked
 * up once however many events the operation sends.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class OperationTenants
{
    /** @var ?string The operation the resolved tenants belong to. */
    private ?string $operationId = null;

    /** @var array<string, array<array-key, true>> The ids resolved in the operation, by tenant type. */
    private array $resolved = [];

    /**
     * Constructor.
     *
     * @param  \SineMacula\Laravel\Iam\Authorization\Translation\TenantTranslator  $tenants
     */
    public function __construct(

        /** Names a tenant by its identifier, asking the resolver every time. */
        private readonly TenantTranslator $tenants,
    ) {}

    /**
     * The tenant id the reference names; a failure is never kept.
     *
     * @param  string  $operationId
     * @param  \SineMacula\Laravel\Authorization\Support\Reference  $tenant
     * @return string
     *
     * @throws \SineMacula\Laravel\Iam\Exceptions\UnresolvedReferenceException
     */
    public function idOf(string $operationId, Reference $tenant): string
    {
        if ($this->operationId !== $operationId) {
            $this->operationId = $operationId;
            $this->resolved    = [];
        }

        if (!isset($this->resolved[$tenant->type][$tenant->id])) {
            $this->tenants->idOf($tenant);
            $this->resolved[$tenant->type][$tenant->id] = true;
        }

        return $tenant->id;
    }
}
