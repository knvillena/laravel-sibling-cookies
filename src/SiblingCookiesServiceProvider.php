<?php

namespace Knvillena\SiblingCookies;

use Illuminate\Support\ServiceProvider;

class SiblingCookiesServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/sibling_cookies.php', 'sibling_cookies');
    }

    public function boot(): void {}
}
