<?php

declare(strict_types = 1);

namespace Tests\Fixtures\Authorization;

use SineMacula\Laravel\Authentication\Contracts\Tenant;
use SineMacula\Laravel\Authentication\Contracts\TenantResolver;

/**
 * Records each id asked for and answers its organisation, unless missing.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class RecordingTenancy implements TenantResolver
{
    /** @var list<string> The ids asked for, in order. */
    public array $asked = [];

    /** @var list<string> The ids that name no organisation. */
    public array $missing = [];

    /**
     * The organisation of the id, or none.
     *
     * @param  string  $tenantId
     * @return ?\SineMacula\Laravel\Authentication\Contracts\Tenant
     */
    #[\Override]
    public function resolve(string $tenantId): ?Tenant
    {
        $this->asked[] = $tenantId;

        return in_array($tenantId, $this->missing, true) ? null : new Organisation($tenantId);
    }
}
