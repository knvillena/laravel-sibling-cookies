<?php

use Illuminate\Auth\SessionGuard;
use Illuminate\Support\Facades\Auth;
use Knvillena\SiblingCookies\Auth\SiblingSessionGuard;

it('sets the renamed remember cookie and not the default sha1 names', function () {
    $this->createUser();

    $response = $this->post('/remember-login');

    $response->assertOk();
    $response->assertCookie('myapp_remember_web');
    $response->assertCookieMissing('remember_web_'.sha1(SessionGuard::class));
    $response->assertCookieMissing('remember_web_'.sha1(SiblingSessionGuard::class));
});

it('keeps SessionGuard session key so pre-upgrade sessions stay valid', function () {
    $user = $this->createUser();

    $this->post('/remember-login')->assertOk();

    expect(session()->get('login_web_'.sha1(SessionGuard::class)))->toBe($user->getKey());
});

it('authenticates a fresh session via the renamed remember cookie', function () {
    $user = $this->createUser();

    $login = $this->post('/remember-login')->assertOk();
    $rememberCookie = $login->getCookie('myapp_remember_web', decrypt: false);

    expect($rememberCookie)->not->toBeNull();

    Auth::forgetGuards();
    session()->invalidate();

    $this->withUnencryptedCookie('myapp_remember_web', $rememberCookie->getValue())
        ->get('/whoami')
        ->assertOk()
        ->assertExactJson([
            'id' => $user->getKey(),
            'via_remember' => true,
        ]);
});

it('authenticates a fresh session through sanctum via the renamed remember cookie', function () {
    $user = $this->createUser();

    $login = $this->post('/remember-login')->assertOk();
    $rememberCookie = $login->getCookie('myapp_remember_web', decrypt: false);

    Auth::forgetGuards();
    session()->invalidate();

    $this->withCredentials()
        ->withUnencryptedCookie('myapp_remember_web', $rememberCookie->getValue())
        ->withHeader('Origin', 'https://spa.domain.test')
        ->getJson('/api/me')
        ->assertOk()
        ->assertExactJson([
            'id' => $user->getKey(),
            'via_remember' => true,
        ]);
});

it('stays authenticated across requests through sanctum AuthenticateSession', function () {
    $user = $this->createUser();

    $this->post('/remember-login')->assertOk();

    $this->withCredentials()
        ->withHeader('Origin', 'https://spa.domain.test')
        ->getJson('/api/me')
        ->assertOk()
        ->assertJsonPath('id', $user->getKey());

    Auth::forgetGuards();

    $this->withCredentials()
        ->withHeader('Origin', 'https://spa.domain.test')
        ->getJson('/api/me')
        ->assertOk()
        ->assertJsonPath('id', $user->getKey());
});

it('forgets the renamed remember cookie on logout', function () {
    $this->createUser();

    $login = $this->post('/remember-login')->assertOk();
    $rememberCookie = $login->getCookie('myapp_remember_web', decrypt: false);

    $logout = $this->withUnencryptedCookie('myapp_remember_web', $rememberCookie->getValue())
        ->post('/logout');

    $logout->assertOk();

    $expired = $logout->getCookie('myapp_remember_web', decrypt: false);

    expect($expired)->not->toBeNull()
        ->and($expired->getExpiresTime())->toBeLessThan(time());
});

it('requeues the renamed remember cookie on logoutOtherDevices', function () {
    $this->createUser('secret-password');

    $login = $this->post('/remember-login')->assertOk();
    $rememberCookie = $login->getCookie('myapp_remember_web', decrypt: false);

    $response = $this->withUnencryptedCookie('myapp_remember_web', $rememberCookie->getValue())
        ->post('/logout-others', ['password' => 'secret-password']);

    $response->assertOk();

    $requeued = $response->getCookie('myapp_remember_web', decrypt: false);

    expect($requeued)->not->toBeNull()
        ->and($requeued->getExpiresTime())->toBeGreaterThan(time());
});

it('forwards the remember duration from guard config', function () {
    $this->createUser();
    config()->set('auth.guards.web.remember', 60);
    Auth::forgetGuards();

    $before = time();
    $response = $this->post('/remember-login');
    $response->assertOk();

    $cookie = $response->getCookie('myapp_remember_web', decrypt: false);

    expect($cookie)->not->toBeNull()
        ->and($cookie->getExpiresTime())->toBeGreaterThanOrEqual($before + 59 * 60)
        ->and($cookie->getExpiresTime())->toBeLessThanOrEqual(time() + 61 * 60);
});

it('resolves the web guard as both SessionGuard and SiblingSessionGuard', function () {
    $guard = Auth::guard('web');

    expect($guard)->toBeInstanceOf(SessionGuard::class)
        ->and($guard)->toBeInstanceOf(SiblingSessionGuard::class);
});
