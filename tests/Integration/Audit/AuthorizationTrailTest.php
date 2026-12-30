<?php

declare(strict_types = 1);

namespace Tests\Integration\Audit;

use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\AuditLog\AuditLogServiceProvider;
use SineMacula\Laravel\AuditLog\Contracts\HeldActorReader;
use SineMacula\Laravel\AuditLog\Facades\AuditLog;
use SineMacula\Laravel\AuditLog\Querying\TrailEntry;
use SineMacula\Laravel\AuditLog\Records\HeldActor;
use SineMacula\Laravel\Authentication\AuthenticationServiceProvider;
use SineMacula\Laravel\Authentication\Contracts\TenantResolver;
use SineMacula\Laravel\Authorization\AuthorizationServiceProvider;
use SineMacula\Laravel\Authorization\Contracts\GrantHook;
use SineMacula\Laravel\Authorization\Facades\Authorization;
use SineMacula\Laravel\Authorization\Models\Permission;
use SineMacula\Laravel\Authorization\Services\GrantPruner;
use SineMacula\Laravel\Authorization\Services\GrantService;
use SineMacula\Laravel\Authorization\Services\RoleService;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Iam\Audit\Mappers\AuthorizationEventMapper;
use SineMacula\Laravel\Iam\Audit\OperationTenants;
use SineMacula\Laravel\Iam\Audit\References;
use SineMacula\Laravel\Iam\Authorization\AuditAccessPolicyAdapter;
use SineMacula\Laravel\Iam\Authorization\PermissionCatalogue;
use SineMacula\Laravel\Iam\Tenancy\Membership;
use SineMacula\Laravel\Iam\Testing\FakeMemberships;
use SineMacula\Laravel\Mfa\MfaServiceProvider;
use SineMacula\Laravel\Sso\SsoServiceProvider;
use Tests\Concerns\MigratesAuditLog;
use Tests\Concerns\RunsAtIsolationLevels;
use Tests\Fixtures\Authorization\Enums\InvoicePermission;
use Tests\Fixtures\Authorization\Organisation;
use Tests\Fixtures\Authorization\OrganisationTenancy;
use Tests\Fixtures\Authorization\RecordingGrantHook;
use Tests\Fixtures\Authorization\RecordingTenancy;
use Tests\Fixtures\Authorization\Staff;
use Tests\Fixtures\Models\Person;
use Tests\TestCase;

/**
 * End-to-end tests of `laravel-authorization`'s records in audit-log's own
 * tables.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(AuditAccessPolicyAdapter::class)]
#[CoversClass(AuthorizationEventMapper::class)]
#[CoversClass(OperationTenants::class)]
final class AuthorizationTrailTest extends TestCase
{
    use MigratesAuditLog, RunsAtIsolationLevels;

    /** @var string The code the application's own entries are recorded under. */
    private const string VIEWED = 'invoice.viewed';

    /** @var string The code a denial is recorded under. */
    private const string DENIED = 'authorization.access_denied';

    /**
     * Store and grant the permissions, record grant hooks and resolve the
     * organisations.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        foreach ([...(new PermissionCatalogue)->permissions()] as $definition) {
            Permission::query()->create(['name' => $definition->name]);
        }

        foreach (InvoicePermission::cases() as $permission) {
            Permission::query()->create(['name' => $permission->value]);
        }

        $this->app?->instance(GrantHook::class, new RecordingGrantHook);
        $this->app?->singleton(TenantResolver::class, OrganisationTenancy::class);
    }

    /**
     * A viewer reads exactly the tenants its grants reach.
     *
     * @param  ?string  $level
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideEveryIsolationLevel')]
    public function testAViewerNeverReadsBeyondItsScope(?string $level): void
    {
        self::runAtIsolationLevel($level);

        $viewer = Staff::query()->create(['name' => 'Ada Lovelace', 'email' => 'ada@example.test']);
        $nobody = Staff::query()->create(['name' => 'Grace Hopper', 'email' => 'grace@example.test']);

        FakeMemberships::fake($this->app)
            ->grant($viewer, Membership::of('org-1'))
            ->grant($viewer, Membership::of('org-2'))
            ->grant($nobody, Membership::of('org-1'));

        $viewer->givePermission('audit-log.count', tenant: new Reference(Organisation::TYPE, 'org-1'));

        foreach (['org-1', 'org-1', 'org-2', null] as $tenantId) {
            AuditLog::event(self::VIEWED)->forTenant(References::tenant($tenantId))->record();
        }

        self::assertSame(2, AuditLog::trail()->forEvent(self::VIEWED)->visibleTo($viewer)->count());
        self::assertSame(0, AuditLog::trail()->forEvent(self::VIEWED)->visibleTo($nobody)->count());
    }

    /**
     * A tenant read only for own activity shows no one else's activity.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testATenantReadOnlyForOwnActivityShowsNoOneElses(): void
    {
        $viewer = Staff::query()->create(['name' => 'Ada Lovelace', 'email' => 'ada@example.test']);
        $other  = Staff::query()->create(['name' => 'Grace Hopper', 'email' => 'grace@example.test']);

        $viewer->givePermission('audit-log.read', tenant: new Reference(Organisation::TYPE, 'org-1'));
        $viewer->givePermission('audit-log.read.own', tenant: new Reference(Organisation::TYPE, 'org-2'));

        foreach ([[$other, 'org-1'], [$other, 'org-2'], [$viewer, 'org-2']] as [$actor, $tenantId]) {
            AuditLog::event(self::VIEWED)->by($actor)->forTenant(References::tenant($tenantId))->record();
        }

        $entries = AuditLog::trail()->forEvent(self::VIEWED)->visibleTo($viewer)->cursorPaginate()->entries;
        $shown   = array_map(static fn (TrailEntry $entry): array => [$entry->actor?->id, $entry->tenant?->id], $entries);

        self::assertSame([[(string) $other->id, 'org-1']], $shown);
    }

    /**
     * A denial inside a transaction is recorded once the transaction ends,
     * either way.
     *
     * @param  ?string  $level
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideEveryIsolationLevel')]
    public function testADenialInsideATransactionIsRecordedOnceItEnds(?string $level): void
    {
        self::runAtIsolationLevel($level);

        $staff = Staff::query()->create(['name' => 'Ada Lovelace', 'email' => 'ada@example.test']);

        try {
            DB::transaction(static function () use ($staff): void {

                self::assertFalse(Authorization::forUser($staff)->can(InvoicePermission::REFUND->value));
                self::assertSame(0, self::denials());

                throw new \RuntimeException('Roll the work back.');
            });
        } catch (\RuntimeException) {
            // The rollback is what this test checks.
        }

        self::assertSame(1, self::denials());

        DB::transaction(static function () use ($staff): void {

            self::assertFalse(Authorization::forUser($staff)->can(InvoicePermission::VOID->value));
            self::assertSame(1, self::denials());
        });

        self::assertSame(2, self::denials());
    }

    /**
     * Each sync of many permissions onto a tenant's role asks for the tenant
     * once.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASyncOfManyPermissionsResolvesItsTenantOnce(): void
    {
        $tenancy = new RecordingTenancy;

        $this->app?->instance(TenantResolver::class, $tenancy);

        $roles = $this->app?->make(RoleService::class);

        self::assertInstanceOf(RoleService::class, $roles);

        $role        = $roles->create('billing', tenant: new Organisation('org-1'));
        $permissions = array_column(InvoicePermission::cases(), 'value');

        self::assertGreaterThan(1, count($permissions));

        $tenancy->asked = [];

        $roles->syncPermissions($role, $permissions);

        $records = DB::table('audit_log_entries')->where('event', 'authorization.permission_granted')->pluck('tenant_id')->all();

        self::assertSame(['org-1'], $tenancy->asked);
        self::assertSame(array_fill(0, count($permissions), 'org-1'), $records);

        $roles->syncPermissions($role, []);

        self::assertSame(['org-1', 'org-1'], $tenancy->asked);
    }

    /**
     * Rows of `[remove, signed in, named]`: the person signed in is named only
     * for a deletion.
     *
     * @return iterable<string, array{0: \Closure(\Tests\Fixtures\Authorization\Staff): mixed, 1: bool, 2: bool}>
     */
    public static function provideRemovals(): iterable
    {
        $delete = static fn (Staff $staff): mixed => $staff->delete();
        $revoke = static fn (Staff $staff): mixed => app(GrantService::class)->revokeAll($staff);
        $prune  = static function (Staff $staff): void {

            DB::table($staff->getTable())->where('id', $staff->id)->delete();

            app(GrantPruner::class)->prune(100);
        };

        yield 'a deletion while signed in' => [$delete, true, true];

        yield 'a deletion with no one signed in' => [$delete, false, false];

        yield 'a trusted revocation while signed in' => [$revoke, true, false];

        yield 'a pruned grantee while signed in' => [$prune, true, false];
    }

    /**
     * A grant removed by a deletion names the person signed in, and one removed
     * by other system work names no one.
     *
     * @param  \Closure(\Tests\Fixtures\Authorization\Staff): mixed  $remove
     * @param  bool  $isSignedIn
     * @param  bool  $isNamed
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideRemovals')]
    public function testOnlyADeletionsRemovalsNameThePersonSignedIn(\Closure $remove, bool $isSignedIn, bool $isNamed): void
    {
        $staff  = Staff::query()->create(['name' => 'Grace Hopper', 'email' => 'grace@example.test']);
        $caller = Person::query()->create(['name' => 'Ada Lovelace', 'email' => 'ada@example.test', 'password' => 'secret']);

        $staff->givePermission(InvoicePermission::REFUND->value);

        if ($isSignedIn) {
            Auth::guard(self::GUARD)->setUser($caller);
        }

        $remove($staff);

        self::assertSame([$isNamed ? (string) $caller->id : null], self::removals()->pluck('actor_id')->all());
    }

    /**
     * Grants removed by a deletion keep their own tenants, never the caller's.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testADeletionsRemovalsKeepTheirOwnTenants(): void
    {
        $staff  = Staff::query()->create(['name' => 'Grace Hopper', 'email' => 'grace@example.test']);
        $actor  = References::of('person', '7') ?? self::fail('The actor has no reference.');
        $reader = \Mockery::mock(HeldActorReader::class, [
            'read' => new HeldActor($actor, null, References::tenant('org-1')),
        ]);

        $staff->givePermission(InvoicePermission::REFUND->value);
        $staff->givePermission(InvoicePermission::REFUND->value, tenant: new Reference(Organisation::TYPE, 'org-2'));

        $this->app?->instance(HeldActorReader::class, $reader);

        Auth::guard(self::GUARD)->setUser(new Person);

        $staff->delete();

        self::assertSame(['7', '7'], self::removals()->pluck('actor_id')->all());
        self::assertEqualsCanonicalizing([null, 'org-2'], self::removals()->pluck('tenant_id')->all());
    }

    /**
     * Run the fixtures' migrations, audit-log's and `laravel-authorization`'s.
     *
     * @return void
     */
    #[\Override]
    protected function defineDatabaseMigrations(): void
    {
        $this->loadMigrationsFrom(dirname(__DIR__, 2) . '/Fixtures/database/migrations');

        $providers = [
            AuthenticationServiceProvider::class,
            MfaServiceProvider::class,
            SsoServiceProvider::class,
            AuditLogServiceProvider::class,
            AuthorizationServiceProvider::class,
        ];

        foreach ($providers as $provider) {

            $file = (new \ReflectionClass($provider))->getFileName();

            assert(is_string($file));

            $this->loadMigrationsFrom(dirname($file, 2) . '/database/migrations');
        }
    }

    /**
     * Name the catalogue and declare the invoice permissions before any
     * provider registers.
     *
     * @param  \Illuminate\Foundation\Application  $app
     * @return void
     */
    #[\Override]
    protected function resolveApplicationConfiguration(mixed $app): void
    {
        parent::resolveApplicationConfiguration($app);

        $app->make('config')->set('authorization.permission_providers', [PermissionCatalogue::class]);
        $app->make('config')->set('authorization.permission_enums', [InvoicePermission::class]);
    }

    /**
     * The entries of permissions taken from a grantee.
     *
     * @return \Illuminate\Database\Query\Builder
     */
    private static function removals(): Builder
    {
        return DB::table('audit_log_entries')->where('event', 'authorization.permission_unassigned');
    }

    /**
     * How many denials the trail holds.
     *
     * @return int
     */
    private static function denials(): int
    {
        return DB::table('audit_log_entries')->where('event', self::DENIED)->count();
    }
}
