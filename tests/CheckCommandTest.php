<?php

use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;

class CustomCsrfMiddleware extends PreventRequestForgery {}

function configurePassingCheck(): void
{
    config()->set('app.url', 'https://api.domain.test');
    config()->set('app.frontend_url', 'https://spa.domain.test');
    config()->set('session.domain', '.domain.test');
    config()->set('session.cookie', 'myapp-session');
    config()->set('session.secure', true);
    config()->set('session.same_site', 'lax');
    config()->set('sibling_cookies.xsrf_cookie', 'myapp-xsrf-token');
    config()->set('sibling_cookies.remember_cookie', 'myapp_remember');
    config()->set('sanctum.stateful', ['spa.domain.test']);
    config()->set('cors', [
        'paths' => ['api/*', 'sanctum/csrf-cookie'],
        'allowed_methods' => ['*'],
        'allowed_origins' => ['https://spa.domain.test'],
        'allowed_origins_patterns' => [],
        'allowed_headers' => ['*'],
        'exposed_headers' => [],
        'max_age' => 0,
        'supports_credentials' => true,
    ]);
}

it('exits 0 when all checks pass and prints effective cookie names and scope note', function () {
    configurePassingCheck();

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('domain.app')
        ->expectsOutputToContain('domain.frontend')
        ->expectsOutputToContain('domain.shared')
        ->expectsOutputToContain('xsrf.wiring')
        ->expectsOutputToContain('names.xsrf-default')
        ->expectsOutputToContain('names.app-name')
        ->expectsOutputToContain('names.guards')
        ->expectsOutputToContain('names.unique')
        ->expectsOutputToContain('flags.secure')
        ->expectsOutputToContain('flags.same-site')
        ->expectsOutputToContain('sanctum.stateful')
        ->expectsOutputToContain('sanctum.origin')
        ->expectsOutputToContain('cors.credentials')
        ->expectsOutputToContain('cors.origin')
        ->expectsOutputToContain('cors.headers')
        ->expectsOutputToContain('cors.csrf-path')
        ->expectsOutputToContain('cors.api-paths')
        ->expectsOutputToContain('session=myapp-session, xsrf=myapp-xsrf-token, remember=web=myapp_remember_web')
        ->expectsOutputToContain("This command sees only this app's configuration.")
        ->doesntExpectOutputToContain('WARN')
        ->doesntExpectOutputToContain('FAIL')
        ->assertExitCode(0);
});

it('exits 0 when only warnings are emitted', function () {
    configurePassingCheck();
    config()->set('sibling_cookies.xsrf_cookie', 'XSRF-TOKEN');

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('names.xsrf-default Every app on domain.test')
        ->doesntExpectOutputToContain('FAIL')
        ->assertExitCode(0);
});

it('fails domain.app when app host does not match session domain', function () {
    configurePassingCheck();
    config()->set('app.url', 'https://api.other.test');

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('domain.app Browsers reject cookies')
        ->assertExitCode(1);
});

it('fails domain.frontend when session domain is empty and frontend host differs', function () {
    configurePassingCheck();
    config()->set('session.domain', null);

    $this->artisan('sibling-cookies:check', ['--origin' => ['https://spa.domain.test']])
        ->expectsOutputToContain('domain.frontend SPA at https://spa.domain.test cannot read the XSRF cookie.')
        ->assertExitCode(1);
});

it('warns domain.single-label when session domain has no dot', function () {
    configurePassingCheck();
    config()->set('app.url', 'https://localhost');
    config()->set('app.frontend_url', 'https://localhost');
    config()->set('session.domain', 'localhost');
    config()->set('sanctum.stateful', ['localhost']);

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('domain.single-label')
        ->assertExitCode(0);
});

it('fails xsrf.wiring when sanctum uses a custom PreventRequestForgery subclass', function () {
    configurePassingCheck();
    config()->set('sanctum.middleware.validate_csrf_token', CustomCsrfMiddleware::class);

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('xsrf.wiring CustomCsrfMiddleware does not issue the renamed cookie.')
        ->assertExitCode(1);
});

it('warns names.xsrf-default on shared domain and on localhost, and passes on non-local host without domain', function () {
    configurePassingCheck();
    config()->set('sibling_cookies.xsrf_cookie', 'XSRF-TOKEN');

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('names.xsrf-default Every app on domain.test')
        ->assertExitCode(0);

    config()->set('session.domain', null);
    config()->set('app.url', 'http://localhost:8000');
    config()->set('app.frontend_url', 'http://localhost:8000');
    config()->set('session.secure', false);
    config()->set('sanctum.stateful', ['localhost:8000']);

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('names.xsrf-default Every app on localhost')
        ->assertExitCode(0);

    config()->set('app.url', 'https://app.example.com');
    config()->set('app.frontend_url', 'https://app.example.com');
    config()->set('session.secure', true);
    config()->set('sanctum.stateful', ['app.example.com']);

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('names.xsrf-default XSRF cookie name is XSRF-TOKEN')
        ->doesntExpectOutputToContain('WARN')
        ->assertExitCode(0);
});

it('warns names.app-name when default APP_NAME cookie names are used', function () {
    configurePassingCheck();
    config()->set('session.cookie', 'laravel_session');

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('names.app-name Name derived from the default APP_NAME')
        ->assertExitCode(0);

    configurePassingCheck();
    config()->set('sibling_cookies.remember_cookie', '');

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('names.app-name Name derived from the default APP_NAME')
        ->expectsOutputToContain('remember=web=laravel_remember_web')
        ->assertExitCode(0);
});

it('fails names.unique when xsrf cookie name matches session cookie name', function () {
    configurePassingCheck();
    config()->set('sibling_cookies.xsrf_cookie', 'myapp-session');

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('names.unique session and xsrf use the same cookie name')
        ->assertExitCode(1);
});

it('fails names.guards when another package overrides the session driver with a plain SessionGuard', function () {
    configurePassingCheck();

    Auth::extend('session', function ($app, string $name, array $config) {
        return new SessionGuard(
            $name,
            Auth::createUserProvider($config['provider'] ?? null),
            $app['session.store'],
        );
    });
    Auth::forgetGuards();

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('names.guards Guard web uses Illuminate\Auth\SessionGuard')
        ->assertExitCode(1);
});

it('checks all three flags.secure outcomes', function () {
    configurePassingCheck();

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('flags.secure Session secure flag matches app.url scheme')
        ->assertExitCode(0);

    config()->set('session.secure', false);
    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('flags.secure Set SESSION_SECURE_COOKIE=true')
        ->assertExitCode(0);

    config()->set('app.url', 'http://api.domain.test');
    config()->set('session.secure', true);
    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('flags.secure Secure cookies are not stored over plain HTTP')
        ->assertExitCode(1);
});

it('checks flags.same-site for lax PASS, strict WARN, and none without secure FAIL', function () {
    configurePassingCheck();

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('flags.same-site Session SameSite is lax')
        ->assertExitCode(0);

    config()->set('session.same_site', 'strict');
    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('flags.same-site Sanctum forces lax on API routes')
        ->assertExitCode(0);

    config()->set('session.same_site', 'none');
    config()->set('session.secure', false);
    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('flags.same-site SameSite=None requires Secure')
        ->assertExitCode(1);
});

it('fails sanctum.stateful when stateful domains are empty', function () {
    configurePassingCheck();
    config()->set('sanctum.stateful', []);

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('sanctum.stateful No stateful domains')
        ->assertExitCode(1);
});

it('checks sanctum.origin for exact match, port mismatch hint, host:port match, and wildcard', function () {
    configurePassingCheck();

    $this->artisan('sibling-cookies:check', ['--origin' => ['https://spa.domain.test']])
        ->expectsOutputToContain('sanctum.origin https://spa.domain.test is stateful')
        ->assertExitCode(0);

    config()->set('app.url', 'http://localhost:8000');
    config()->set('session.domain', null);
    config()->set('session.secure', false);
    config()->set('sanctum.stateful', ['localhost']);
    config()->set('cors.allowed_origins', ['http://localhost:3000']);

    $this->artisan('sibling-cookies:check', ['--origin' => ['http://localhost:3000']])
        ->expectsOutputToContain('sanctum.origin http://localhost:3000 is not stateful. Add localhost:3000 to SANCTUM_STATEFUL_DOMAINS (include the port)')
        ->assertExitCode(1);

    config()->set('sanctum.stateful', ['localhost:3000']);
    $this->artisan('sibling-cookies:check', ['--origin' => ['http://localhost:3000']])
        ->expectsOutputToContain('sanctum.origin http://localhost:3000 is stateful')
        ->assertExitCode(0);

    configurePassingCheck();
    config()->set('sanctum.stateful', ['*.domain.test']);
    $this->artisan('sibling-cookies:check', ['--origin' => ['https://spa.domain.test']])
        ->expectsOutputToContain('sanctum.origin https://spa.domain.test is stateful')
        ->assertExitCode(0);
});

it('warns sanctum.entries for scheme, leading dot, and leading wildcard', function (string $entry) {
    configurePassingCheck();
    config()->set('sanctum.stateful', ['spa.domain.test', $entry]);

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain("sanctum.entries Stateful entry '{$entry}'")
        ->assertExitCode(0);
})->with([
    'scheme' => 'https://spa.domain.test',
    'leading dot' => '.domain.test',
    'leading wildcard' => '*.domain.test',
]);

it('fails cors.credentials when supports_credentials is false for cross-origin SPA', function () {
    configurePassingCheck();
    config()->set('cors.supports_credentials', false);

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('cors.credentials Browsers drop cookies')
        ->assertExitCode(1);
});

it('fails cors.origin when frontend origin is not allowed', function () {
    configurePassingCheck();
    config()->set('cors.allowed_origins', ['https://other.domain.test']);

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('cors.origin https://spa.domain.test is not in cors.allowed_origins')
        ->assertExitCode(1);
});

it('warns cors.any-origin when allowed_origins contains wildcard with credentials', function () {
    configurePassingCheck();
    config()->set('cors.allowed_origins', ['*']);

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain("cors.any-origin With credentials, '*' reflects every Origin.")
        ->assertExitCode(0);
});

it('fails cors.headers when X-XSRF-TOKEN is not allowed', function () {
    configurePassingCheck();
    config()->set('cors.allowed_headers', ['Content-Type', 'Accept']);

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('cors.headers Preflight will block the X-XSRF-TOKEN header')
        ->assertExitCode(1);
});

it('fails cors.csrf-path when sanctum csrf-cookie route is not covered by cors.paths', function () {
    configurePassingCheck();
    config()->set('cors.paths', ['api/*']);

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('cors.csrf-path CORS paths do not cover /sanctum/csrf-cookie')
        ->assertExitCode(1);
});

it('warns cors.api-paths when an api-middleware route is not covered by cors.paths', function () {
    configurePassingCheck();
    Route::middleware('api')->get('/v2/uncovered', fn () => 'ok');

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('cors.api-paths Cross-origin calls to these routes get no CORS headers: v2/uncovered')
        ->assertExitCode(0);
});

it('warns origins.none when no --origin or FRONTEND_URL is set', function () {
    configurePassingCheck();
    config()->set('app.frontend_url', null);

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('origins.none No frontend origin')
        ->assertExitCode(0);
});

it('compares domain.app and domain.frontend case-insensitively', function () {
    configurePassingCheck();
    config()->set('app.url', 'https://API.Domain.Test');
    config()->set('session.domain', '.DOMAIN.TEST');
    config()->set('sanctum.stateful', ['SPA.Domain.Test']);
    config()->set('cors.allowed_origins', ['https://SPA.Domain.Test']);

    $this->artisan('sibling-cookies:check', ['--origin' => ['https://SPA.Domain.Test']])
        ->expectsOutputToContain('domain.app App host api.domain.test matches session domain domain.test')
        ->expectsOutputToContain('domain.frontend SPA at https://SPA.Domain.Test can read cookies for domain.test')
        ->doesntExpectOutputToContain('FAIL')
        ->assertExitCode(0);

    config()->set('session.domain', null);
    config()->set('app.url', 'https://APP.Domain.Test');
    config()->set('sanctum.stateful', ['app.domain.test']);

    $this->artisan('sibling-cookies:check', ['--origin' => ['https://app.domain.test']])
        ->expectsOutputToContain('domain.frontend SPA at https://app.domain.test can read cookies for app.domain.test')
        ->doesntExpectOutputToContain('FAIL')
        ->assertExitCode(0);
});

it('strips app.url subpath when checking cors.csrf-path and cors.api-paths', function () {
    configurePassingCheck();
    config()->set('app.url', 'https://api.domain.test/app');
    Route::middleware('api')->get('/api/users', fn () => 'ok');

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('cors.csrf-path CORS covers /sanctum/csrf-cookie')
        ->expectsOutputToContain('cors.api-paths CORS covers all api routes')
        ->doesntExpectOutputToContain('WARN')
        ->doesntExpectOutputToContain('FAIL')
        ->assertExitCode(0);
});

it('does not crash when the Kernel contract binding lacks getMiddlewareGroups', function () {
    configurePassingCheck();
    $app = $this->app;
    $this->app->instance(Kernel::class, new class($app) implements Kernel
    {
        public function __construct(private $app) {}

        public function bootstrap(): void {}

        public function handle($request)
        {
            return response('ok');
        }

        public function terminate($request, $response): void {}

        public function getApplication()
        {
            return $this->app;
        }
    });

    $this->artisan('sibling-cookies:check')
        ->expectsOutputToContain('xsrf.wiring CSRF middleware resolves to SiblingPreventRequestForgery')
        ->doesntExpectOutputToContain('FAIL')
        ->assertExitCode(0);
});
