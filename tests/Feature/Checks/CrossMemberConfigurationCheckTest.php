<?php

declare(strict_types = 1);

namespace Tests\Feature\Checks;

use Illuminate\Contracts\Foundation\Application;
use Orchestra\Testbench\Attributes\WithConfig;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Authentication\AuthenticationServiceProvider;
use SineMacula\Laravel\Authentication\Contracts\TenantResolver;
use SineMacula\Laravel\Authentication\Tenancy\ResolveNoTenant;
use SineMacula\Laravel\Authorization\Contracts\ResourceTenantResolver;
use SineMacula\Laravel\Authorization\Contracts\TenantTree;
use SineMacula\Laravel\Authorization\Resolvers\FlatTenantTree;
use SineMacula\Laravel\Authorization\Resolvers\NoResourceTenant;
use SineMacula\Laravel\Iam\Audit\AuditSettings;
use SineMacula\Laravel\Iam\Audit\CaptureExclusions;
use SineMacula\Laravel\Iam\Authorization\AuthorizationSeams;
use SineMacula\Laravel\Iam\Checks\AuditCheck;
use SineMacula\Laravel\Iam\Checks\CrossMemberConfigurationCheck;
use SineMacula\Laravel\Iam\Checks\Sso\SsoBridgeCheck;
use SineMacula\Laravel\Iam\Checks\StorageCheck;
use SineMacula\Laravel\Iam\Contracts\Memberships;
use SineMacula\Laravel\Iam\Contracts\MfaRequirements;
use SineMacula\Laravel\Iam\Mfa\MfaSeams;
use SineMacula\Laravel\Iam\Sso\SsoSeams;
use SineMacula\Laravel\Iam\Tenancy\TenancySeams;
use SineMacula\Laravel\Iam\Testing\FakeMemberships;
use SineMacula\Laravel\Mfa\Contracts\LastFactorPolicy;
use SineMacula\Laravel\Mfa\Contracts\TenantRequirement;
use SineMacula\Laravel\Mfa\Enums\Operation;
use SineMacula\Laravel\Mfa\Lifecycle\RequiredFactorPolicy;
use SineMacula\Laravel\Sso\Config\Checks\EndpointsCheck;
use SineMacula\Laravel\Sso\Freshness\Enums\FreshnessOperation;
use Tests\Concerns\RunsChecks;
use Tests\Fixtures\Authorization\OwnResourceTenants;
use Tests\Fixtures\Mfa\AnswersMfaRequirements;
use Tests\Fixtures\Resolvers\OpenTenancy;
use Tests\Fixtures\Tenancy\ScriptedTenantRequirement;
use Tests\Fixtures\Tenancy\StoredTenantTree;
use Tests\TestCase;

/**
 * Feature tests for the cross-member configuration check.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(CrossMemberConfigurationCheck::class)]
final class CrossMemberConfigurationCheckTest extends TestCase
{
    use RunsChecks;

    /** @var string Why MFA's operations undeclared for the guard the tests sign in on are refused. */
    private const string UNDECLARED = 'MFA\'s freshness operations [%s] are not declared for guard [api] under `authentication.freshness` or the guard\'s `freshness`.';

    /** @var string Why a tenant resolver still on `laravel-authentication`'s default is refused. */
    private const string NO_TENANT_RESOLVER = 'SineMacula\Laravel\Authentication\Contracts\TenantResolver is still bound to'
        . ' SineMacula\Laravel\Authentication\Tenancy\ResolveNoTenant while SSO\'s enforcement is on, MFA\'s tenant requirement is bound,'
        . ' laravel-authorization\'s grants are reported to SSO\'s scope widening, laravel-authorization decides audit reads in your memberships\' tenants,'
        . ' or laravel-authorization reads the tenant tree:'
        . ' bind a resolver that resolves every tenant id'
        . ' to the tenant whose `getTenantIdentifier()` is that id.';

    /** @var string Why a tenant resolver still on its default is noted while authorization is on. */
    private const string TENANTS_UNRESOLVED = 'SineMacula\Laravel\Authentication\Contracts\TenantResolver is still bound to'
        . ' SineMacula\Laravel\Authentication\Tenancy\ResolveNoTenant while `iam.adapters.authorization` is on:'
        . ' the audit access policy and AdministrativeCheck throw for every tenant they name; bind a resolver unless nothing acts in a tenant.';

    /**
     * Turn authorization off so only each test's own rule needs a resolver, and
     * answer the MFA requirements.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->app?->make('config')->set(AuthorizationSeams::SWITCH, false);
        $this->app?->bind(MfaRequirements::class, AnswersMfaRequirements::class);
    }

    /**
     * Unanswered MFA requirements are refused once MFA alone cannot tell where
     * a factor is needed, unless the application decides removals itself.
     *
     * @return void
     */
    public function testTheMfaRequirementsMustBeAnsweredWhereMfaCannotTell(): void
    {
        $app = $this->app ?? self::fail('The application has not booted.');

        $this->declare(array_column(Operation::cases(), 'value'));

        $app->offsetUnset(MfaRequirements::class);

        self::assertSame([], self::problems($this->check()->checks()));

        $app->instance(TenantResolver::class, new OpenTenancy);
        $app->bind(TenantRequirement::class, ScriptedTenantRequirement::class);

        $unbound = MfaRequirements::class . ' is unbound; bind an implementation of your own to it, as MFA has more than one application or a tenant requirement.';

        self::assertSame([$unbound], self::problems($this->check()->checks()));

        $app->bind(LastFactorPolicy::class, RequiredFactorPolicy::class);

        self::assertSame([], self::problems($this->check()->checks()));
    }

    /**
     * MFA's operations must be declared for each MFA application's guard.
     *
     * @return void
     */
    public function testMfasOperationsMustBeDeclared(): void
    {
        $operations = 'mfa.add_factor, mfa.replace_factor, mfa.remove_factor, mfa.generate_recovery_codes';

        self::assertSame([sprintf(self::UNDECLARED, $operations)], self::problems($this->check()->checks()));

        $this->declare(array_column(Operation::cases(), 'value'));

        self::assertSame([], self::problems($this->check()->checks()));
        self::assertTrue($this->check()->applies());
        self::assertSame('configuration', $this->check()->subject());
    }

    /**
     * The guard's own freshness block declares, and removes with `null`.
     *
     * @return void
     */
    public function testTheGuardsOwnBlockDeclaresAndRemoves(): void
    {
        $config = $this->app?->make('config');

        $this->declare(['mfa.add_factor', 'mfa.replace_factor', 'mfa.remove_factor']);

        $config?->set('auth.guards.api.freshness', ['mfa.generate_recovery_codes' => ['max_age_seconds' => 300, 'proofs' => ['additional_factor']], 'mfa.add_factor' => null]);

        self::assertSame([sprintf(self::UNDECLARED, 'mfa.add_factor')], self::problems($this->check()->checks()));

        $config?->set('auth.guards.api.freshness', 'not a block');
        $config?->set('authentication.freshness', 'not a block');

        self::assertCount(1, self::problems($this->check()->checks()));
    }

    /**
     * Every MFA application must name a guard.
     *
     * @return void
     */
    public function testEveryMfaApplicationMustBeAGuard(): void
    {
        $this->declare(array_column(Operation::cases(), 'value'));

        $this->app?->make('config')->set('mfa.applications.admin', ['types' => ['totp']]);

        self::assertSame(['`mfa.applications.admin` names no guard in `auth.guards`: MFA\'s application is the guard of the same name.'], self::problems($this->check()->checks()));

        $this->app?->make('config')->set('mfa.applications', [['types' => ['totp']]]);

        self::assertSame(['`mfa.applications.0` names no guard in `auth.guards`: MFA\'s application is the guard of the same name.'], self::problems($this->check()->checks()));
    }

    /**
     * An MFA application on a guard of another driver than `jwt` is refused.
     *
     * @return void
     */
    public function testEveryMfaApplicationMustBeAJwtGuard(): void
    {
        $config  = $this->app?->make('config');
        $refusal = '`mfa.applications.machines` names a guard in `auth.guards` whose driver is not `jwt`: MFA\'s application is a guard that holds sessions.';

        $this->declare(array_column(Operation::cases(), 'value'));

        $config?->set('mfa.applications.machines', ['types' => ['totp']]);

        foreach ([['driver' => 'api_key', 'provider' => 'people'], ['driver' => 'session'], ['provider' => 'people']] as $guard) {
            $config?->set('auth.guards.machines', $guard);

            self::assertSame([$refusal], self::problems($this->check()->checks()));
        }

        $config?->set('auth.guards.machines', ['driver' => 'jwt', 'provider' => 'people']);

        self::assertSame([], self::problems($this->check()->checks()));
    }

    /**
     * A guard offering passkeys only as an MFA factor needs a relying party.
     *
     * @return void
     */
    public function testAnApplicationOfferingPasskeysNeedsAValidRelyingParty(): void
    {
        $config  = $this->app?->make('config');
        $refusal = 'Passkey relying party `id` for guard [api] must be a lower-case host name, not an IP address:'
            . ' set `authentication.passkeys.relying_party.id` or the guard\'s `passkeys.id` override.';

        $this->declare(array_column(Operation::cases(), 'value'));

        $config?->set('authentication.passkeys.relying_party', ['id' => null, 'name' => 'IAM', 'origins' => []]);

        self::assertSame([], self::problems($this->check()->checks()));

        $config?->set('mfa.applications.api.types', ['totp', 'passkey']);

        self::assertSame([$refusal], self::problems($this->check()->checks()));

        $config?->set(MfaSeams::SWITCH, false);

        self::assertSame([], self::problems($this->check()->checks()));

        $config?->set(MfaSeams::SWITCH, true);
        $config?->set('auth.guards.api.passkeys', ['id' => self::RELYING_PARTY, 'origins' => [self::ORIGIN]]);

        self::assertSame([], self::problems($this->check()->checks()));
    }

    /**
     * Passkeys offered on no `jwt` guard report only the guard.
     *
     * @return void
     */
    public function testAPasskeyApplicationOnNoGuardReportsTheGuardOnly(): void
    {
        $config = $this->app?->make('config');

        $this->declare(array_column(Operation::cases(), 'value'));

        $config?->set('authentication.passkeys.relying_party', ['id' => null, 'name' => 'IAM', 'origins' => []]);
        $config?->set('mfa.applications.admin', ['types' => ['passkey']]);

        self::assertSame(['`mfa.applications.admin` names no guard in `auth.guards`: MFA\'s application is the guard of the same name.'], self::problems($this->check()->checks()));
    }

    /**
     * With no MFA application and SSO out of use, nothing is required.
     *
     * @return void
     */
    public function testNoApplicationsRequireNothing(): void
    {
        $this->app?->make('config')->set('mfa.applications', null);

        self::assertSame([], self::problems($this->check()->checks()));
    }

    /**
     * Ways a tenant comes to be resolved.
     *
     * @return iterable<string, array{0: \Closure(\Illuminate\Contracts\Foundation\Application): void}>
     */
    public static function provideTenantRules(): iterable
    {
        yield 'a requirement bound' => [static function (Application $app): void {
            $app->bind(TenantRequirement::class, ScriptedTenantRequirement::class);
        }];

        yield 'SSO\'s enforcement on' => [static function (Application $app): void {
            $app->make('config')->set(TenancySeams::ENFORCEMENT, true);
        }];

        yield 'grants reported to SSO\'s scope widening' => [static function (Application $app): void {
            $app->make('config')->set(AuthorizationSeams::SWITCH, true);
        }];

        yield 'audit reads decided in memberships\' tenants' => [static function (Application $app): void {
            $app->make('config')->set(AuthorizationSeams::SWITCH, true);
            $app->make('config')->set(SsoSeams::SWITCH, false);
            $app->bind(Memberships::class, FakeMemberships::class);
        }];
    }

    /**
     * The default tenant resolver is refused while a tenant rule applies.
     *
     * @param  \Closure(\Illuminate\Contracts\Foundation\Application): void  $rule
     * @return void
     */
    #[DataProvider('provideTenantRules')]
    public function testTheTenantResolverMustResolveWhileATenantsRuleReachesASession(\Closure $rule): void
    {
        $app = $this->app;

        assert($app instanceof Application);

        $this->declare(array_column(Operation::cases(), 'value'));

        $rule($app);

        self::assertSame([self::NO_TENANT_RESOLVER], self::problems($this->check()->checks()));
        self::assertNotContains(self::TENANTS_UNRESOLVED, self::notes($this->check()->checks()));

        $app->make(TenantResolver::class);

        self::assertSame([self::NO_TENANT_RESOLVER], self::problems($this->check()->checks()));

        $app->instance(TenantResolver::class, new ResolveNoTenant);

        self::assertSame([self::NO_TENANT_RESOLVER], self::problems($this->check()->checks()));

        $app->instance(TenantResolver::class, new OpenTenancy);

        self::assertSame([], self::problems($this->check()->checks()));

        $app->singleton(TenantResolver::class, OpenTenancy::class);

        self::assertSame([], self::problems($this->check()->checks()));

        $app->singleton(TenantResolver::class, static fn (): TenantResolver => new OpenTenancy);

        self::assertSame([], self::problems($this->check()->checks()));
    }

    /**
     * With SSO off, grants need no tenant resolver, but the default is noted.
     *
     * @return void
     */
    public function testTheDefaultTenantResolverIsNotedWhileAuthorizationIsOnAndSsoIsOff(): void
    {
        $app    = $this->app ?? self::fail('The application has not booted.');
        $config = $app->make('config');

        $this->declare(array_column(Operation::cases(), 'value'));

        $config->set(SsoSeams::SWITCH, false);

        self::assertSame([], self::notes($this->check()->checks()));

        $config->set(AuthorizationSeams::SWITCH, true);

        self::assertSame([], self::problems($this->check()->checks()));
        self::assertSame([self::TENANTS_UNRESOLVED], self::notes($this->check()->checks()));

        $app->instance(TenantResolver::class, new OpenTenancy);

        self::assertSame([], self::problems($this->check()->checks()));
        self::assertSame([], self::notes($this->check()->checks()));
    }

    /**
     * A bound tenant tree refuses `ResolveNoTenant`; the flat tree does not.
     *
     * @return void
     */
    public function testTheTenantResolverMustResolveWithATree(): void
    {
        $app = $this->app ?? self::fail('The application has not booted.');

        $this->declare(array_column(Operation::cases(), 'value'));

        $app->make('config')->set(SsoSeams::SWITCH, false);

        self::assertSame([], self::problems($this->check()->checks()));

        $app->instance(TenantTree::class, new StoredTenantTree);

        self::assertSame([self::NO_TENANT_RESOLVER], self::problems($this->check()->checks()));

        $app->instance(TenantTree::class, new FlatTenantTree);

        self::assertSame([], self::problems($this->check()->checks()));
    }

    /**
     * Without a tenant rule, `ResolveNoTenant` is allowed.
     *
     * @return void
     */
    public function testNoTenantsRuleRequiresNoResolver(): void
    {
        $config = $this->app?->make('config');

        $this->declare(array_column(Operation::cases(), 'value'));

        $config?->set(TenancySeams::ENFORCEMENT, false);

        $app = $this->app ?? self::fail('The application has not booted.');

        self::assertTrue(AuthenticationServiceProvider::isPackageDefault($app, TenantResolver::class));
        self::assertSame([], self::problems($this->check()->checks()));
    }

    /**
     * The default resource tenant resolver is noted while tenants are in use.
     *
     * @return void
     */
    public function testTheResourceTenantResolverIsNotedWhilePeopleActInTenants(): void
    {
        $app = $this->app;

        assert($app instanceof Application);

        $note = sprintf(
            '%s is still %s while people act in tenants: no record is refused for its tenant unless its model declares its tenancy'
                . ' (QueryableResource) or names its tenant (AuthorizableResource); name a resolver in `authorization.resource_tenant_resolver`, or bind %s.',
            ResourceTenantResolver::class,
            NoResourceTenant::class,
            ResourceTenantResolver::class,
        );

        $this->declare(array_column(Operation::cases(), 'value'));

        self::assertSame([], self::notes($this->check()->checks()));

        $app->bind(Memberships::class, FakeMemberships::class);

        self::assertSame([], self::problems($this->check()->checks()));
        self::assertSame([$note], self::notes($this->check()->checks()));

        $app->bind(ResourceTenantResolver::class, OwnResourceTenants::class);

        self::assertSame([], self::notes($this->check()->checks()));
    }

    /**
     * A resource tenant resolver named in configuration is not noted.
     *
     * @return void
     */
    #[WithConfig('authorization.resource_tenant_resolver', OwnResourceTenants::class, defer: false)]
    public function testAResourceTenantResolverTheApplicationNamesIsNotNoted(): void
    {
        $this->app?->bind(Memberships::class, FakeMemberships::class);

        $this->declare(array_column(Operation::cases(), 'value'));

        self::assertSame([], self::problems($this->check()->checks()));
        self::assertSame([], self::notes($this->check()->checks()));
    }

    /**
     * SSO's operations must be declared only while SSO is in use.
     *
     * @return void
     */
    public function testSsosOperationsMustBeDeclaredWhileSsoIsInUse(): void
    {
        $config = $this->app?->make('config');

        $this->declare(array_column(Operation::cases(), 'value'));

        $config?->set('sso.applications', ['api' => []]);

        self::assertSame([], self::problems($this->check()->checks()));

        $config?->set('sso.features.saml2', true);

        $problems = self::problems($this->check()->checks());

        self::assertCount(1, $problems);
        self::assertStringStartsWith('SSO\'s freshness operations [sso.connection.trust, ', $problems[0]);

        $this->declare([...array_column(Operation::cases(), 'value'), ...array_column(FreshnessOperation::cases(), 'value')]);

        self::assertSame([], self::problems($this->check()->checks()));
    }

    /**
     * An SSO application must be a `jwt` guard while SSO is in use.
     *
     * @return void
     */
    public function testEverySsoApplicationMustBeAJwtGuardWhileSsoIsInUse(): void
    {
        $config  = $this->app?->make('config');
        $noGuard = '`sso.applications.portal` names no guard in `auth.guards`: SSO\'s application is the guard of the same name.';
        $refusal = '`sso.applications.portal` names a guard in `auth.guards` whose driver is not `jwt`: SSO\'s application is a guard that holds sessions.';

        $this->declare([...array_column(Operation::cases(), 'value'), ...array_column(FreshnessOperation::cases(), 'value')]);

        $config?->set('sso.applications', ['portal' => []]);

        self::assertSame([], self::problems($this->check()->checks()));

        $config?->set('sso.features.saml2', true);

        self::assertSame([$noGuard], self::problems($this->check()->checks()));

        foreach ([['driver' => 'session', 'provider' => 'people'], ['driver' => 'api_key', 'provider' => 'people']] as $guard) {
            $config?->set('auth.guards.portal', $guard);

            self::assertSame([$refusal], self::problems($this->check()->checks()));
        }

        $config?->set('auth.guards.portal', ['driver' => 'jwt', 'provider' => 'people']);

        self::assertSame([], self::problems($this->check()->checks()));
    }

    /**
     * SSO's settings are checked once each, by the SSO and storage checks.
     *
     * @return void
     */
    public function testSsosBulletsAreHeldBySsosCheck(): void
    {
        $config = $this->app?->make('config');

        $config?->set('sso.features.saml2', true);
        $config?->set('sso.applications', ['api' => ['unlinked_handoffs' => true]]);
        $config?->set('sso.endpoints.base_url', null);

        self::assertSame([
            '`sso.applications.api` is served by SSO, but its guard does not list `external_provider` among laravel-authentication\'s sign-in methods.',
            '`sso.applications.api.unlinked_handoffs` must stay off under laravel-iam: an unlinked result is provisioned or refused, never handed off.',
        ], self::problems($this->bridge()->checks()));

        $endpoints = $this->app?->make(EndpointsCheck::class);

        assert($endpoints instanceof EndpointsCheck);

        self::assertStringStartsWith('`sso.endpoints.base_url` must be', self::problems($endpoints->checks())[0]);

        $config?->set('database.connections.elsewhere', ['driver' => 'sqlite', 'database' => ':memory:']);
        $config?->set('sso.storage.connection', 'elsewhere');

        $storage = $this->app->make(StorageCheck::class);

        self::assertCount(1, array_filter(self::problems($storage->checks()), static fn (string $problem): bool => str_contains($problem, 'sso.storage.connection')));
        self::assertSame([], array_filter(self::problems($this->bridge()->checks()), static fn (string $problem): bool => str_contains($problem, 'sso.')
            && !str_contains($problem, 'sso.applications')));
    }

    /**
     * Audit-log's settings are checked by the audit check.
     *
     * @return void
     */
    public function testAuditLogsBulletsAreHeldByTheAuditCheck(): void
    {
        $config = $this->app?->make('config');

        $config?->set(CaptureExclusions::GATE_KEY, true);

        self::assertCount(3, self::problems($this->audit()->checks()));

        $config?->set(CaptureExclusions::EXCEPT_GUARDS_KEY, ['*']);
        $config?->set(CaptureExclusions::GATE_KEY, false);
        $config?->set(AuditSettings::REQUIRE_REGISTERED, true);

        self::assertSame([], self::problems($this->audit()->checks()));
    }

    /**
     * Declare the operations under laravel-authentication's freshness.
     *
     * @param  list<string>  $operations
     * @return void
     */
    private function declare(array $operations): void
    {
        $config = $this->app?->make('config');

        /** @var array<string, mixed> $freshness */
        $freshness = $config?->get('authentication.freshness');

        foreach ($operations as $operation) {
            $freshness[$operation] = ['max_age_seconds' => 900, 'proofs' => ['additional_factor']];
        }

        $config?->set('authentication.freshness', $freshness);
    }

    /**
     * The check, resolved as `iam:check` resolves it.
     *
     * @return \SineMacula\Laravel\Iam\Checks\CrossMemberConfigurationCheck
     */
    private function check(): CrossMemberConfigurationCheck
    {
        $check = $this->app?->make(CrossMemberConfigurationCheck::class);

        assert($check instanceof CrossMemberConfigurationCheck);

        return $check;
    }

    /**
     * The check SSO's own runs for this package.
     *
     * @return \SineMacula\Laravel\Iam\Checks\Sso\SsoBridgeCheck
     */
    private function bridge(): SsoBridgeCheck
    {
        $check = $this->app?->make(SsoBridgeCheck::class);

        assert($check instanceof SsoBridgeCheck);

        return $check;
    }

    /**
     * The audit check.
     *
     * @return \SineMacula\Laravel\Iam\Checks\AuditCheck
     */
    private function audit(): AuditCheck
    {
        $check = $this->app?->make(AuditCheck::class);

        assert($check instanceof AuditCheck);

        return $check;
    }
}
