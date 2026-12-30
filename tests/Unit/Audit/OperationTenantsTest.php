<?php

declare(strict_types = 1);

namespace Tests\Unit\Audit;

use Illuminate\Container\Container;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Authentication\Contracts\TenantResolver;
use SineMacula\Laravel\Authorization\Support\Reference;
use SineMacula\Laravel\Iam\Audit\OperationTenants;
use SineMacula\Laravel\Iam\Authorization\Translation\TenantTranslator;
use SineMacula\Laravel\Iam\Exceptions\UnresolvedReferenceException;
use SineMacula\Laravel\Iam\Tenancy\TenantReferences;
use Tests\Fixtures\Authorization\Organisation;
use Tests\Fixtures\Authorization\RecordingTenancy;

/**
 * Unit tests for the tenant looked up once per authorization operation.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(OperationTenants::class)]
final class OperationTenantsTest extends TestCase
{
    /** @var \Tests\Fixtures\Authorization\RecordingTenancy The resolver asked. */
    private RecordingTenancy $tenancy;

    /** @var \SineMacula\Laravel\Iam\Audit\OperationTenants The lookups under test. */
    private OperationTenants $tenants;

    /**
     * Look tenants up through a recording resolver.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        $container     = new Container;
        $this->tenancy = new RecordingTenancy;

        $container->instance(TenantResolver::class, $this->tenancy);

        $this->tenants = new OperationTenants(new TenantTranslator(new TenantReferences($container)));
    }

    /**
     * One operation asks for its tenant once, even one deleted since.
     *
     * @return void
     */
    public function testOneOperationAsksForItsTenantOnce(): void
    {
        self::assertSame('org-1', $this->tenants->idOf('first', self::organisation('org-1')));

        $this->tenancy->missing = ['org-1'];

        self::assertSame('org-1', $this->tenants->idOf('first', self::organisation('org-1')));
        self::assertSame(['org-1'], $this->tenancy->asked);
    }

    /**
     * Each tenant of an operation is asked for once, whatever their order.
     *
     * @return void
     */
    public function testEachTenantOfAnOperationIsAskedForOnce(): void
    {
        self::assertSame('org-1', $this->tenants->idOf('first', self::organisation('org-1')));
        self::assertSame('org-2', $this->tenants->idOf('first', self::organisation('org-2')));
        self::assertSame('org-1', $this->tenants->idOf('first', self::organisation('org-1')));
        self::assertSame(['org-1', 'org-2'], $this->tenancy->asked);
    }

    /**
     * Another operation asks for the same tenant again.
     *
     * @return void
     */
    public function testAnotherOperationAsksAgain(): void
    {
        $this->tenants->idOf('first', self::organisation('org-1'));
        $this->tenants->idOf('second', self::organisation('org-1'));

        self::assertSame(['org-1', 'org-1'], $this->tenancy->asked);
    }

    /**
     * The same id under another type is checked, and refused.
     *
     * @return void
     */
    public function testTheSameIdUnderAnotherTypeIsRefused(): void
    {
        $this->tenants->idOf('first', self::organisation('org-1'));

        $this->expectException(UnresolvedReferenceException::class);

        $this->tenants->idOf('first', new Reference('another-type', 'org-1'));
    }

    /**
     * A tenant that did not resolve is asked for again.
     *
     * @return void
     */
    public function testAFailedLookupIsNotKept(): void
    {
        $this->tenancy->missing = ['org-1'];

        try {
            $this->tenants->idOf('first', self::organisation('org-1'));
            self::fail('The missing tenant resolved.');
        } catch (UnresolvedReferenceException) {
            $this->tenancy->missing = [];
        }

        self::assertSame('org-1', $this->tenants->idOf('first', self::organisation('org-1')));
        self::assertSame(['org-1', 'org-1'], $this->tenancy->asked);
    }

    /**
     * A reference to the organisation.
     *
     * @param  string  $id
     * @return \SineMacula\Laravel\Authorization\Support\Reference
     */
    private static function organisation(string $id): Reference
    {
        return new Reference(Organisation::TYPE, $id);
    }
}
