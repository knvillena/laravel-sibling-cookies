<?php

namespace Knvillena\SiblingCookies\Tests;

use Knvillena\SiblingCookies\SiblingCookiesServiceProvider;
use Laravel\Sanctum\SanctumServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    protected function getPackageProviders($app): array
    {
        return [
            SanctumServiceProvider::class,
            SiblingCookiesServiceProvider::class,
        ];
    }
}
