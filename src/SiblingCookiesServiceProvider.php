<?php

namespace Knvillena\SiblingCookies;

use Illuminate\Auth\AuthManager;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;
use Illuminate\Support\ServiceProvider;
use Knvillena\SiblingCookies\Auth\SiblingSessionGuard;
use Knvillena\SiblingCookies\Console\CheckCommand;
use Knvillena\SiblingCookies\Http\Middleware\SiblingPreventRequestForgery;

class SiblingCookiesServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/sibling_cookies.php', 'sibling_cookies');

        $this->app->bind(PreventRequestForgery::class, SiblingPreventRequestForgery::class);
        $this->app->bind(ValidateCsrfToken::class, SiblingPreventRequestForgery::class);
        $this->app->bind(VerifyCsrfToken::class, SiblingPreventRequestForgery::class);

        $this->callAfterResolving('auth', function (AuthManager $auth) {
            $auth->extend('session', function ($app, string $name, array $config) use ($auth) {
                // Mirrors AuthManager::createSessionDriver(); re-check on Laravel upgrades.
                $guard = new SiblingSessionGuard(
                    $name,
                    $auth->createUserProvider($config['provider'] ?? null),
                    $app['session.store'],
                    rehashOnLogin: $app['config']->get('hashing.rehash_on_login', true),
                    timeboxDuration: $app['config']->get('auth.timebox_duration', 200000),
                    hashKey: $app['config']->get('app.key'),
                );

                $guard->setCookieJar($app['cookie']);

                $guard->setDispatcher($app['events']);

                $guard->setRequest($app->refresh('request', $guard, 'setRequest'));

                if (isset($config['remember'])) {
                    $guard->setRememberDuration($config['remember']);
                }

                return $guard;
            });
        });
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__.'/../config/sibling_cookies.php' => config_path('sibling_cookies.php'),
        ], 'sibling-cookies-config');

        if ($this->app->runningInConsole()) {
            $this->commands([CheckCommand::class]);
        }
    }
}
