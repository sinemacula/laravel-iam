<?php

declare(strict_types = 1);

namespace Tests\Integration\Mfa;

use Orchestra\Testbench\Attributes\WithConfig;
use PHPUnit\Framework\Attributes\CoversMethod;
use SineMacula\Laravel\Authentication\Secrets\Secret;
use SineMacula\Laravel\Iam\Facades\Iam;
use SineMacula\Laravel\Iam\IamManager;
use SineMacula\Laravel\Iam\Mfa\MfaSeams;
use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;
use Tests\Fixtures\Mfa\Pending\Concerns\ArrangesPendingSessions;
use Tests\TestCase;

/**
 * Integration tests for MFA's caller of a pending sign-in, from its credential.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversMethod(IamManager::class, 'pendingCaller')]
#[WithConfig(MfaSeams::SWITCH, false, defer: false)]
final class PendingCallerTest extends TestCase
{
    use ArrangesPendingSessions;

    /**
     * Bind the pending adapters and the stand-ins that leave a sign-in pending.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->bindPendingSeams();
    }

    /**
     * A pending sign-in's credential is MFA's caller for that sign-in, with the
     * client given.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAPendingCredentialIsTheSignInsCaller(): void
    {
        $person     = $this->createPerson();
        $credential = $this->signInPending($person);
        $client     = new ClientContext('203.0.113.7', 'signing-in-agent');
        $expected   = $this->pendingContextFor($credential);

        $caller = Iam::pendingCaller(self::GUARD, new Secret($credential), $client);

        self::assertNotNull($caller?->pending);
        self::assertSame($expected->sessionId, $caller->pending->sessionId);
        self::assertSame(self::GUARD, $caller->application);
        self::assertEquals(ProofOwner::of($person), ProofOwner::of($caller->pending->identity));
        self::assertSame($client, $caller->client);
    }

    /**
     * A credential that names no live pending sign-in is no caller.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testACredentialNamingNoSignInIsNoCaller(): void
    {
        $this->signInPending($this->createPerson());

        self::assertNull(Iam::pendingCaller(self::GUARD, new Secret('not-a-pending-credential')));
    }
}
