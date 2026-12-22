<?php

declare(strict_types = 1);

namespace Tests\Integration\Mfa;

use Illuminate\Support\Facades\Config;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Iam\Contracts\MfaRequirements;
use SineMacula\Laravel\Iam\Mfa\LastFactorPolicyAdapter;
use SineMacula\Laravel\Mfa\Contracts\IdentityRequirement;
use SineMacula\Laravel\Mfa\Contracts\LastFactorPolicy;
use SineMacula\Laravel\Mfa\Contracts\TenantRequirement;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Facades\Mfa;
use SineMacula\Laravel\Mfa\Models\Factor;
use SineMacula\Laravel\Mfa\Requirements\Requirement;
use Tests\Concerns\MigratesMembers;
use Tests\Concerns\SignsInPeople;
use Tests\Fixtures\Mfa\AnswersMfaRequirements;
use Tests\Fixtures\Mfa\FactorChanges\Concerns\ArrangesFactorChanges;
use Tests\Fixtures\Mfa\RequiresARecentFurtherFactor;
use Tests\Fixtures\Models\Person;
use Tests\Fixtures\Tenancy\ScriptedTenantRequirement;
use Tests\TestCase;

/**
 * Tests that a person's last factor is kept for every application they may use.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(LastFactorPolicyAdapter::class)]
final class LastFactorPolicyAdapterTest extends TestCase
{
    use ArrangesFactorChanges, MigratesMembers, SignsInPeople;

    /** @var string An application other than the one the removal is made from. */
    private const string ADMIN = 'admin';

    /** @var string The refusal while nothing answers for every application. */
    private const string UNBOUND = MfaRequirements::class . ' is unbound; bind an implementation of your own to it, as MFA has more than one application or a tenant requirement.';

    /**
     * Rows of `[the application's mode here, its mode in admin, the
     * requirements answered, whether the only factor may be removed]`.
     *
     * @return iterable<string, array{0: string, 1: string, 2: array<string, \SineMacula\Laravel\Mfa\Requirements\Requirement>, 3: bool}>
     */
    public static function provideRequirements(): iterable
    {
        $none     = Requirement::none();
        $required = Requirement::none()->withMultifactor();

        yield 'nothing requires a factor' => ['enrolled', 'never', [self::GUARD => $none, self::ADMIN => $none], true];

        yield 'required here' => ['never', 'never', [self::GUARD => $required, self::ADMIN => $none], false];

        yield 'required in the other application' => ['never', 'never', [self::GUARD => $none, self::ADMIN => $required], false];

        yield 'the other application always requires one' => ['never', 'always', [self::GUARD => $none, self::ADMIN => $none], false];

        yield 'an always application the person may not use' => ['never', 'always', [self::GUARD => $none], true];

        yield 'always here, with this application not answered' => ['always', 'never', [], false];
    }

    /**
     * The last factor stays while any application the person uses requires one.
     *
     * @param  string  $here
     * @param  string  $admin
     * @param  array<string, \SineMacula\Laravel\Mfa\Requirements\Requirement>  $requirements
     * @param  bool  $allowed
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideRequirements')]
    public function testTheLastFactorStaysWhileAnyApplicationRequiresOne(string $here, string $admin, array $requirements, bool $allowed): void
    {
        $this->configureApplications($here, $admin);
        $this->app?->instance(MfaRequirements::class, new AnswersMfaRequirements($requirements));

        $person = $this->createPerson();

        self::assertSame($allowed, $this->allowsRemoval($person, $this->confirmedFactor($person)));
    }

    /**
     * A factor covering the other application lets the first go.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnotherFactorCoversTheOtherApplication(): void
    {
        $this->configureApplications('never', 'always');
        $this->app?->instance(MfaRequirements::class, new AnswersMfaRequirements([self::ADMIN => Requirement::none()]));

        $person = $this->createPerson();
        $factor = $this->confirmedFactor($person);

        $this->confirmedFactor($person);

        self::assertTrue($this->allowsRemoval($person, $factor));
    }

    /**
     * MFA asks before its lock and under it, each time on the write connection.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARemovalIsRefusedForTheOtherApplication(): void
    {
        $this->configureApplications('never', 'never');

        $answers = new AnswersMfaRequirements([self::ADMIN => Requirement::none()->withMultifactor()]);

        $this->app?->instance(MfaRequirements::class, $answers);

        $person  = $this->createPerson();
        $session = $this->signIn($person)->record;
        $kept    = $this->confirmedFactor($person);
        $removed = $this->confirmedFactor($person);

        $this->actingOnSession($session, self::GUARD);
        $this->stepUpWith($person, $session, $kept->id);

        self::assertTrue(Mfa::removeFactor(self::servedCaller(), $removed->id)->wasMade());
        self::assertSame([true, true], $answers->onWrite);
        self::assertSame(FailureReason::LAST_FACTOR, Mfa::removeFactor(self::servedCaller(), $kept->id)->reason);
        self::assertTrue(Factor::query()->whereKey($kept->id)->exists());
    }

    /**
     * Requirements that cannot be read stop the removal.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testRequirementsThatCannotBeReadThrow(): void
    {
        $failure = new \RuntimeException('The requirements cannot be read.');

        $this->app?->instance(MfaRequirements::class, new AnswersMfaRequirements(failure: $failure));

        $person = $this->createPerson();

        $this->expectExceptionObject($failure);

        $this->allowsRemoval($person, $this->confirmedFactor($person));
    }

    /**
     * An answer naming an unknown application throws, whatever it requires, as
     * the application it was meant for would go unprotected.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnUnknownApplicationThrows(): void
    {
        $this->configureApplications('never', 'always');
        $this->app?->instance(MfaRequirements::class, new AnswersMfaRequirements([self::GUARD => Requirement::none(), 'admn' => Requirement::none()]));

        $person = $this->createPerson();

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage(MfaRequirements::class . ' answered for [admn], which `mfa.applications` does not name.');

        $this->allowsRemoval($person, $this->confirmedFactor($person));
    }

    /**
     * With one application and no tenants, MFA's own policy decides unbound.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testMfasPolicyDecidesForOneApplicationWithoutTenants(): void
    {
        $person = $this->createPerson();
        $factor = $this->confirmedFactor($person);

        self::assertTrue($this->allowsRemoval($person, $factor));

        $this->app?->instance(IdentityRequirement::class, new RequiresARecentFurtherFactor(300));

        self::assertFalse($this->allowsRemoval($person, $factor));
    }

    /**
     * Rows of what makes MFA's own policy unable to tell.
     *
     * @return iterable<string, array{0: bool}>
     */
    public static function provideUnanswerableApplications(): iterable
    {
        yield 'another application' => [false];

        yield 'a tenant requirement' => [true];
    }

    /**
     * Unbound, a removal MFA cannot judge alone throws.
     *
     * @param  bool  $tenants
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideUnanswerableApplications')]
    public function testUnboundRequirementsThrowWhereMfaCannotTell(bool $tenants): void
    {
        if ($tenants) {
            $this->app?->bind(TenantRequirement::class, ScriptedTenantRequirement::class);
        } else {
            $this->configureApplications('never', 'never');
        }

        $person = $this->createPerson();

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage(self::UNBOUND);

        $this->allowsRemoval($person, $this->confirmedFactor($person));
    }

    /**
     * Set the mode of the guard's application and of admin.
     *
     * @param  string  $here
     * @param  string  $admin
     * @return void
     */
    private function configureApplications(string $here, string $admin): void
    {
        Config::set('mfa.applications.' . self::GUARD . '.requirement', $here);
        Config::set('mfa.applications.' . self::ADMIN, ['types' => ['totp'], 'requirement' => $admin, 'first_factor' => ['method' => 'password', 'channel' => 'password']]);
    }

    /**
     * Whether the bound policy lets the factor go, with the person's stored
     * factors.
     *
     * @param  \Tests\Fixtures\Models\Person  $person
     * @param  \SineMacula\Laravel\Mfa\Models\Factor  $factor
     * @return bool
     *
     * @throws \Throwable
     */
    private function allowsRemoval(Person $person, Factor $factor): bool
    {
        $app = $this->app ?? self::fail('The application has not booted.');

        return $app->make(LastFactorPolicy::class)->allowsRemoval($person, self::GUARD, $factor, $person->authFactors()->get());
    }
}
