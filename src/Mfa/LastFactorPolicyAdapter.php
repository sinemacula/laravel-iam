<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Iam\Mfa;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Collection;
use SineMacula\Laravel\Authentication\Database\WriteConnection;
use SineMacula\Laravel\Iam\Contracts\MfaRequirements;
use SineMacula\Laravel\Iam\Tenancy\TenantMfaRequirements;
use SineMacula\Laravel\Mfa\Applications\ApplicationSettings;
use SineMacula\Laravel\Mfa\Contracts\Factor;
use SineMacula\Laravel\Mfa\Contracts\LastFactorPolicy;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Enums\RequirementMode;
use SineMacula\Laravel\Mfa\Lifecycle\FactorCoverage;
use SineMacula\Laravel\Mfa\Lifecycle\RequiredFactorPolicy;
use SineMacula\Laravel\Mfa\Requirements\Requirement;

/**
 * Keeps an identity's cover in every application that requires a factor of it,
 * as the application's `MfaRequirements` answers. MFA's own policy, which knows
 * one application and the active tenant, decides while that is enough.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class LastFactorPolicyAdapter implements LastFactorPolicy
{
    /** @var string The failure for requirements only the application can answer. */
    private const string UNBOUND = '%s is unbound; bind an implementation of your own to it, as MFA has more than one application or a tenant requirement.';

    /** @var string The failure for an answer naming no application of MFA's. */
    private const string UNKNOWN = '%s answered for [%s], which `mfa.applications` does not name.';

    /**
     * Constructor.
     *
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @param  \Illuminate\Contracts\Config\Repository  $config
     * @param  \SineMacula\Laravel\Iam\Tenancy\TenantMfaRequirements  $tenants
     * @param  \SineMacula\Laravel\Mfa\Lifecycle\FactorCoverage  $coverage
     */
    public function __construct(

        /** Finds the application's requirements on every call. */
        private Container $container,

        /** The configuration MFA's applications are read from. */
        private Repository $config,

        /** Tells whether the application binds a tenant requirement. */
        private TenantMfaRequirements $tenants,

        /** MFA's rule for the factors left. */
        private FactorCoverage $coverage,
    ) {}

    /**
     * Whether every application that requires a factor keeps its cover.
     *
     * @formatter:off
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  string  $application
     * @param  \SineMacula\Laravel\Mfa\Contracts\Factor  $factor
     * @param  \Illuminate\Database\Eloquent\Collection<int, \Illuminate\Database\Eloquent\Model&\SineMacula\Laravel\Mfa\Contracts\EloquentFactor>  $factors
     * @return bool
     *
     * @formatter:on
     *
     * @throws \Throwable
     */
    #[\Override]
    public function allowsRemoval(MultiFactorAuthenticatable $identity, string $application, Factor $factor, Collection $factors): bool
    {
        $this->assertAnswerable();

        if (!$this->container->bound(MfaRequirements::class)) {
            return $this->container->make(RequiredFactorPolicy::class)->allowsRemoval($identity, $application, $factor, $factors);
        }

        return $this->coverage->allowsRemoval($identity, $this->requiring($identity, $application), $factor, $factors);
    }

    /**
     * Refuse to guess at requirements only the application can answer.
     *
     * @return void
     *
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    public function assertAnswerable(): void
    {
        if ($this->container->bound(MfaRequirements::class)) {
            return;
        }

        if ($this->tenants->isConfigured() || count(ApplicationSettings::names($this->config)) > 1) {
            throw new \LogicException(sprintf(self::UNBOUND, MfaRequirements::class));
        }
    }

    /**
     * The applications that require a factor of the identity, read on the write
     * connection. The one the removal is made from is always judged.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  string  $application
     * @return list<string>
     *
     * @throws \LogicException
     * @throws \Throwable
     */
    private function requiring(MultiFactorAuthenticatable $identity, string $application): array
    {
        $contract     = $this->container->make(MfaRequirements::class);
        $requirements = WriteConnection::during($identity, static fn (): array => $contract->of($identity));
        $unknown      = array_diff(array_keys($requirements), ApplicationSettings::names($this->config));

        if ($unknown !== []) {
            throw new \LogicException(sprintf(self::UNKNOWN, MfaRequirements::class, implode(', ', $unknown)));
        }

        return array_keys(array_filter(
            $requirements + [$application => Requirement::none()],
            fn (Requirement $requirement, string $name): bool => !$requirement->isEmpty()
                || (new ApplicationSettings($this->config, $name))->requirement() === RequirementMode::ALWAYS,
            ARRAY_FILTER_USE_BOTH,
        ));
    }
}
