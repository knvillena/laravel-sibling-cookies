<?php

use Knvillena\SiblingCookies\SiblingCookiesServiceProvider;

it('loads the service provider with the default xsrf cookie name', function () {
    expect($this->app->getProviders(SiblingCookiesServiceProvider::class))->not->toBeEmpty()
        ->and(config('sibling_cookies.xsrf_cookie'))->toBe('XSRF-TOKEN');
});
