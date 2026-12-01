<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Iam\Tenancy;

use Illuminate\Contracts\Container\Container;
use SineMacula\Laravel\Authentication\Contracts\Session;
use SineMacula\Laravel\Authentication\Contracts\Tenant;
use SineMacula\Laravel\Authentication\Contracts\TenantAuthenticationPolicy;
use SineMacula\Laravel\Authentication\Support\IdentifierCoercion;
use SineMacula\Laravel\Authentication\Tenancy\TenantPolicyContext;
use SineMacula\Laravel\Authentication\Tenancy\TenantRequirement;
use SineMacula\Laravel\Iam\Exceptions\UnresolvedReferenceException;
use SineMacula\Laravel\Iam\Sso\ConnectionTrust;
use SineMacula\Laravel\Iam\Sso\IdentityReferences;
use SineMacula\Laravel\Iam\Sso\Translation\ClientTranslator;
use SineMacula\Laravel\Sso\Contracts\Enforcement;
use SineMacula\Laravel\Sso\Enforcement\EnforcementPolicy;
use SineMacula\Laravel\Sso\Enforcement\Enums\ExemptionOutcome;
use SineMacula\Laravel\Sso\Enforcement\ExemptionGate;
use SineMacula\Laravel\Sso\Http\ClientContext as SsoClient;

/**
 * Answers `laravel-authentication`'s tenant policy from SSO's enforcement and
 * exemption gate and the application's MFA tenant requirement.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class TenantAuthenticationPolicyAdapter implements TenantAuthenticationPolicy
{
    /**
     * Constructor.
     *
     * @param  \Illuminate\Contracts\Container\Container  $container
     * @param  \SineMacula\Laravel\Iam\Tenancy\TenantMfaRequirements  $requirements
     * @param  \SineMacula\Laravel\Iam\Sso\IdentityReferences  $identities
     * @param  \SineMacula\Laravel\Iam\Sso\ConnectionTrust  $connections
     */
    public function __construct(

        /** Resolves SSO's enforcement and its exemption gate on each call. */
        private Container $container,

        /** Asks the application's MFA tenant requirement. */
        private TenantMfaRequirements $requirements,

        /** Names the identity to SSO. */
        private IdentityReferences $identities,

        /** Whether the tenant owns the connection the session signed in through. */
        private ConnectionTrust $connections,
    ) {}

    /**
     * What the tenant requires of the session or sign-in.
     *
     * @param  \SineMacula\Laravel\Authentication\Tenancy\TenantPolicyContext  $context
     * @return \SineMacula\Laravel\Authentication\Tenancy\TenantRequirement
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     * @throws \JsonException
     * @throws \LogicException
     * @throws \SineMacula\Laravel\Iam\Exceptions\UnresolvedReferenceException
     */
    #[\Override]
    public function requirementFor(TenantPolicyContext $context): TenantRequirement
    {
        $tenantId     = self::tenantIdOf($context->tenant);
        $policy       = $this->container->make(Enforcement::class)->policy($tenantId, $context->application);
        $connectionId = $context->connectionId();
        $satisfied    = $connectionId !== null && $policy->isRequired() && $policy->isSatisfiedBy($connectionId);
        $accepted     = $connectionId === null || in_array($connectionId, $policy->connectionIds, true) || $this->connections->owns($tenantId, $connectionId);
        $exemption    = $policy->isRequired() && !$satisfied ? $this->exemption($policy, $context, $accepted) : null;
        $factor       = $this->requirements->requirementFor($context, $tenantId);
        $connections  = $policy->isRequired() && $exemption !== ExemptionOutcome::EXEMPT ? $policy->connectionIds : null;

        return new TenantRequirement(TenantPolicyVersion::of($policy, $exemption, $factor, $accepted), $factor, $connections, $accepted);
    }

    /**
     * The tenant's identifier as SSO and MFA name it.
     *
     * @param  \SineMacula\Laravel\Authentication\Contracts\Tenant  $tenant
     * @return string
     *
     * @throws \SineMacula\Laravel\Iam\Exceptions\UnresolvedReferenceException
     */
    public static function tenantIdOf(Tenant $tenant): string
    {
        $tenantId = IdentifierCoercion::stringify($tenant->getTenantIdentifier());

        return $tenantId === null || $tenantId === '' ? throw UnresolvedReferenceException::forTenantIdentifier() : $tenantId;
    }

    /**
     * Whether the identity is exempt from a rule its session does not satisfy.
     *
     * @param  \SineMacula\Laravel\Sso\Enforcement\EnforcementPolicy  $policy
     * @param  \SineMacula\Laravel\Authentication\Tenancy\TenantPolicyContext  $context
     * @param  bool  $accepted
     * @return \SineMacula\Laravel\Sso\Enforcement\Enums\ExemptionOutcome
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     * @throws \SineMacula\Laravel\Iam\Exceptions\UnresolvedReferenceException
     */
    private function exemption(EnforcementPolicy $policy, TenantPolicyContext $context, bool $accepted): ExemptionOutcome
    {
        $identity  = $this->identities->reference($context->identity);
        $sessionId = self::sessionIdOf($context->session);
        $client    = $context->client === null ? new SsoClient(null, null) : ClientTranslator::toSso($context->client);

        $gate = $this->container->make(ExemptionGate::class);

        // Only an admitted call the tenant does not refuse reports its exemption.
        return $context->rejudging || !$accepted
            ? $gate->judge($policy, $context->application, $identity)
            : $gate->admit($policy, $context->application, $identity, $client, $sessionId);
    }

    /**
     * The session's id, or `null` for a sign-in not yet written.
     *
     * @param  ?\SineMacula\Laravel\Authentication\Contracts\Session  $session
     * @return ?string
     */
    private static function sessionIdOf(?Session $session): ?string
    {
        return $session === null ? null : IdentifierCoercion::stringify($session->getSessionIdentifier());
    }
}
