<?php

namespace Knvillena\SiblingCookies;

use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;
use Illuminate\Support\ServiceProvider;
use Knvillena\SiblingCookies\Http\Middleware\SiblingPreventRequestForgery;

class SiblingCookiesServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/sibling_cookies.php', 'sibling_cookies');

        $this->app->bind(PreventRequestForgery::class, SiblingPreventRequestForgery::class);
        $this->app->bind(ValidateCsrfToken::class, SiblingPreventRequestForgery::class);
        $this->app->bind(VerifyCsrfToken::class, SiblingPreventRequestForgery::class);
    }

    public function boot(): void {}
}
