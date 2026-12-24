<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Iam\Authorization;

use Illuminate\Container\Container;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Foundation\Exceptions\Handler;
use Illuminate\Http\Request;
use SineMacula\Laravel\Authorization\Contracts\SubjectResolver;
use SineMacula\Laravel\Authorization\Evaluation\RequirementFreshness;
use SineMacula\Laravel\Authorization\Exceptions\InsufficientAuthenticationException as AuthorizationRefusal;
use SineMacula\Laravel\Iam\Authorization\Translation\RequirementTranslator;
use SineMacula\Laravel\Mfa\Context\CallerContext;
use SineMacula\Laravel\Mfa\Exceptions\InsufficientAuthenticationException as StepUp;
use SineMacula\Laravel\Mfa\Facades\Mfa;

/**
 * Maps `laravel-authorization`'s insufficient-authentication refusal to MFA's
 * step-up exception, when it was decided on the caller's session.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class InsufficientAuthenticationMapping
{
    /**
     * Constructor.
     *
     * @param  \SineMacula\Laravel\Iam\Authorization\Translation\RequirementTranslator  $requirements
     */
    public function __construct(

        /** Translates the refusal's requirement into MFA's. */
        private RequirementTranslator $requirements,
    ) {}

    /**
     * Register the mapping when both switches were on at binding time.
     *
     * @param  \Illuminate\Contracts\Foundation\Application  $app
     * @param  bool  $on
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public static function register(Application $app, bool $on): void
    {
        if (!$on) {
            return;
        }

        if ($app->resolved(ExceptionHandler::class)) {
            self::mapOn($app->make(ExceptionHandler::class));
        } else {
            $app->afterResolving(ExceptionHandler::class, static function (ExceptionHandler $handler): void {

                self::mapOn($handler);
            });
        }
    }

    /**
     * MFA's step-up for the first requirement MFA can express, or `null`.
     *
     * @param  \SineMacula\Laravel\Mfa\Context\CallerContext  $caller
     * @param  ?string  $session
     * @param  \SineMacula\Laravel\Authorization\Exceptions\InsufficientAuthenticationException  $refusal
     * @return ?\SineMacula\Laravel\Mfa\Exceptions\InsufficientAuthenticationException
     */
    public function stepUp(CallerContext $caller, ?string $session, AuthorizationRefusal $refusal): ?StepUp
    {
        if (!self::isDecidedOn($session, $refusal)) {
            return null;
        }

        foreach ($refusal->requirements() as $candidate) {

            try {
                $requirement = $this->requirements->toMfa($candidate->requirement);
            } catch (\InvalidArgumentException) {
                continue;
            }

            return Mfa::stepUpRefusal($caller, $requirement);
        }

        return null;
    }

    /**
     * Whether the refusal was decided on the session, compared by fingerprint.
     *
     * @param  ?string  $session
     * @param  \SineMacula\Laravel\Authorization\Exceptions\InsufficientAuthenticationException  $refusal
     * @return bool
     */
    private static function isDecidedOn(?string $session, AuthorizationRefusal $refusal): bool
    {
        $decided = $refusal->getDecision()?->freshness?->session;

        return $session !== null && $decided === (new RequirementFreshness($session))->session;
    }

    /**
     * Register the exception mapping on Laravel's own handler.
     *
     * @param  \Illuminate\Contracts\Debug\ExceptionHandler  $handler
     * @return void
     */
    private static function mapOn(ExceptionHandler $handler): void
    {
        if (!$handler instanceof Handler) {
            return;
        }

        // Mapped, not rendered: an application's catch-all renderer runs first.
        $handler->map(static function (AuthorizationRefusal $refusal): \Throwable {

            // The handler passes no request or session, so read the bound ones.
            $container = Container::getInstance();
            $session   = $container->make(SubjectResolver::class)->resolve()?->session;

            if (!self::isDecidedOn($session, $refusal)) {
                return $refusal;
            }

            $caller = CallerContext::fromRequest($container->make(Request::class));

            return $container->make(self::class)->stepUp($caller, $session, $refusal) ?? $refusal;
        });
    }
}
