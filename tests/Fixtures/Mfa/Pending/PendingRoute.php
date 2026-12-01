<?php

declare(strict_types = 1);

namespace Tests\Fixtures\Mfa\Pending;

use Illuminate\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use SineMacula\Laravel\Authentication\Http\Middleware\UsePendingCredential;

/**
 * Declares a request's pending credential as a route behind
 * `authentication.pending` does.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class PendingRoute
{
    /** @var string The action MFA's verification route declares. */
    public const string VERIFY = 'mfa.verify';

    /**
     * The request, declaring a pending credential for the action.
     *
     * @param  \Illuminate\Http\Request  $request
     * @param  string  $action
     * @return \Illuminate\Http\Request
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     * @throws \LogicException
     */
    public static function declaring(Request $request, string $action = self::VERIFY): Request
    {
        Container::getInstance()->make(UsePendingCredential::class)->handle($request, static fn (): Response => new Response, $action);

        return $request;
    }
}
