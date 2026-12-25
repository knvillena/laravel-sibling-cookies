<?php

use Illuminate\Cookie\CookieValuePrefix;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;

function encryptedXsrfHeader(string $cookieName, string $token): string
{
    $encrypter = app('encrypter');

    return $encrypter->encrypt(
        CookieValuePrefix::create($cookieName, $encrypter->getKey()).$token,
        false,
    );
}

it('sets the renamed xsrf cookie on web routes with session cookie attributes', function () {
    $response = $this->get('/web');

    $response->assertOk();
    $response->assertCookieMissing('XSRF-TOKEN');

    $cookie = $response->getCookie('myapp-xsrf-token', decrypt: false);

    expect($cookie)->not->toBeNull()
        ->and($cookie->getDomain())->toBe(config('session.domain'))
        ->and($cookie->getPath())->toBe(config('session.path'))
        ->and($cookie->isSecure())->toBe(config('session.secure'))
        ->and($cookie->getSameSite())->toBe(config('session.same_site'))
        ->and($cookie->isHttpOnly())->toBeFalse();
});

it('preserves auto-HTTPS secure cookie behavior when session.secure is null', function () {
    config()->set('session.secure', null);

    $httpsCookie = $this->get('https://api.domain.test/web')
        ->assertOk()
        ->getCookie('myapp-xsrf-token', decrypt: false);

    $httpCookie = $this->get('http://api.domain.test/web')
        ->assertOk()
        ->getCookie('myapp-xsrf-token', decrypt: false);

    expect($httpsCookie)->not->toBeNull()
        ->and($httpsCookie->isSecure())->toBeTrue()
        ->and($httpCookie)->not->toBeNull()
        ->and($httpCookie->isSecure())->toBeFalse();
});

it('sets the renamed xsrf cookie on sanctum csrf-cookie route', function () {
    $response = $this->get('/sanctum/csrf-cookie');

    $response->assertNoContent();
    $response->assertCookieMissing('XSRF-TOKEN');
    $response->assertCookie('myapp-xsrf-token');
});

it('keeps XSRF-TOKEN by default when xsrf_cookie is not configured', function () {
    $defaults = require __DIR__.'/../config/sibling_cookies.php';

    expect($defaults['xsrf_cookie'])->toBe('XSRF-TOKEN');

    config()->set('sibling_cookies.xsrf_cookie', $defaults['xsrf_cookie']);

    $response = $this->get('/web');

    $response->assertOk();
    $response->assertCookie('XSRF-TOKEN');
    $response->assertCookieMissing('myapp-xsrf-token');
});

it('enforces csrf in local env and accepts X-XSRF-TOKEN from the renamed cookie', function () {
    $this->app['env'] = 'local';

    $this->withSession(['_token' => 'known-token'])
        ->post('/web')
        ->assertStatus(419);

    $header = encryptedXsrfHeader('myapp-xsrf-token', 'known-token');

    $this->withSession(['_token' => 'known-token'])
        ->withHeader('X-XSRF-TOKEN', $header)
        ->post('/web')
        ->assertOk();
});

it('shares allowSameSite static state with PreventRequestForgery', function () {
    $this->app['env'] = 'local';
    PreventRequestForgery::allowSameSite();

    $this->withSession(['_token' => 'known-token'])
        ->withHeader('Sec-Fetch-Site', 'same-site')
        ->post('/web')
        ->assertOk();
});

it('shares except static state with PreventRequestForgery', function () {
    $this->app['env'] = 'local';
    PreventRequestForgery::except(['web']);

    $this->withSession(['_token' => 'known-token'])
        ->post('/web')
        ->assertOk();
});

it('honors route-level withoutMiddleware on PreventRequestForgery', function () {
    $this->app['env'] = 'local';

    $this->withSession(['_token' => 'known-token'])
        ->post('/web-without-csrf')
        ->assertOk();
});

it('enforces csrf and sets the renamed cookie in sanctum stateful pipeline', function () {
    $this->app['env'] = 'local';
    $user = $this->createUser();

    $this->actingAs($user, 'web')
        ->withSession(['_token' => 'known-token'])
        ->withHeader('Origin', 'https://spa.domain.test')
        ->postJson('/api/ping')
        ->assertStatus(419);

    $header = encryptedXsrfHeader('myapp-xsrf-token', 'known-token');

    $response = $this->actingAs($user, 'web')
        ->withSession(['_token' => 'known-token'])
        ->withHeaders([
            'Origin' => 'https://spa.domain.test',
            'X-XSRF-TOKEN' => $header,
        ])
        ->postJson('/api/ping');

    $response->assertOk();
    $response->assertCookie('myapp-xsrf-token');
    $response->assertCookieMissing('XSRF-TOKEN');
});

it('does not activate sanctum stateful pipeline or set xsrf cookie for non-stateful origins', function () {
    $response = $this->withHeader('Origin', 'https://other.test')
        ->postJson('/api/ping');

    $response->assertUnauthorized();
    $response->assertCookieMissing('myapp-xsrf-token');
    $response->assertCookieMissing('XSRF-TOKEN');
});

it('issues the renamed cookie for both ValidateCsrfToken and VerifyCsrfToken in sanctum config', function (string $middleware) {
    $this->app['env'] = 'local';
    $user = $this->createUser();
    config()->set('sanctum.middleware.validate_csrf_token', $middleware);

    $header = encryptedXsrfHeader('myapp-xsrf-token', 'known-token');

    $response = $this->actingAs($user, 'web')
        ->withSession(['_token' => 'known-token'])
        ->withHeaders([
            'Origin' => 'https://spa.domain.test',
            'X-XSRF-TOKEN' => $header,
        ])
        ->postJson('/api/ping');

    $response->assertOk();
    $response->assertCookie('myapp-xsrf-token');
    $response->assertCookieMissing('XSRF-TOKEN');
})->with([
    'ValidateCsrfToken' => ValidateCsrfToken::class,
    'VerifyCsrfToken' => VerifyCsrfToken::class,
]);
