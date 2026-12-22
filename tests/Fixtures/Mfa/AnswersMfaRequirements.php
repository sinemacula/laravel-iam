<?php

declare(strict_types = 1);

namespace Tests\Fixtures\Mfa;

use Illuminate\Database\Connection;
use Illuminate\Database\Eloquent\Model;
use SineMacula\Laravel\Iam\Contracts\MfaRequirements;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;

/**
 * Answers the requirements given, and records whether each read was routed to
 * the write connection.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class AnswersMfaRequirements implements MfaRequirements
{
    /** @var list<bool> Whether each question was asked on the write connection. */
    public array $onWrite = [];

    /**
     * Constructor.
     *
     * @param  array<string, \SineMacula\Laravel\Mfa\Requirements\Requirement>  $requirements
     * @param  ?\Throwable  $failure
     */
    public function __construct(

        /** The requirement of each application. */
        private readonly array $requirements = [],

        /** What asking throws, if anything. */
        private readonly ?\Throwable $failure = null,
    ) {}

    /**
     * The requirements given, unless told to fail.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @return array<string, \SineMacula\Laravel\Mfa\Requirements\Requirement>
     *
     * @throws \Throwable
     */
    #[\Override]
    public function of(MultiFactorAuthenticatable $identity): array
    {
        $read = \Closure::bind(static fn (Connection $bound): bool => $bound->readOnWriteConnection, null, Connection::class);

        $this->onWrite[] = $identity instanceof Model && $read($identity->getConnection());

        return $this->failure === null ? $this->requirements : throw $this->failure;
    }
}
