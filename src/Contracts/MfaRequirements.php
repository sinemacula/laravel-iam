<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Iam\Contracts;

use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;

/**
 * Answers what MFA an identity needs in every application it may use, so its
 * last factor there is kept whichever application the removal is made from.
 *
 * Asked before MFA's lock on the identity and again under it, so read the
 * answer afresh, in a query count that does not grow with its tenants, and take
 * no lock. Throw when it cannot be read whole: the removal is then not made.
 *
 * @api
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
interface MfaRequirements
{
    /**
     * The strictest of the identity's own requirement and its tenants' in each
     * application it may use, keyed by the application's name in
     * `mfa.applications`; an empty requirement where none asks for anything.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @return array<string, \SineMacula\Laravel\Mfa\Requirements\Requirement>
     *
     * @throws \Throwable
     */
    public function of(MultiFactorAuthenticatable $identity): array;
}
