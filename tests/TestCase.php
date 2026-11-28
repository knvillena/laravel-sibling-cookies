<?php

namespace Knvillena\SiblingCookies\Tests;

use Illuminate\Foundation\Auth\User;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Knvillena\SiblingCookies\SiblingCookiesServiceProvider;
use Laravel\Sanctum\Http\Middleware\EnsureFrontendRequestsAreStateful;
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

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=');
        $app['config']->set('app.name', 'My App');
        $app['config']->set('app.url', 'https://api.domain.test');
        $app['config']->set('session.driver', 'array');
        $app['config']->set('session.domain', '.domain.test');
        $app['config']->set('session.secure', true);
        $app['config']->set('sibling_cookies.xsrf_cookie', 'myapp-xsrf-token');
        $app['config']->set('sibling_cookies.remember_cookie', 'myapp_remember');
        $app['config']->set('sanctum.stateful', ['spa.domain.test']);
        $app['config']->set('sanctum.guard', ['web']);
        $app['config']->set('database.default', 'testing');
        $app['config']->set('auth.providers.users.model', User::class);
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadLaravelMigrations();
    }

    protected function defineRoutes($router): void
    {
        $router->middleware('web')->group(function ($router) {
            $router->get('/web', fn () => 'ok');
            $router->post('/web', fn () => 'ok');
            $router->post('/web-without-csrf', fn () => 'ok')
                ->withoutMiddleware(PreventRequestForgery::class);

            $router->post('/remember-login', function () {
                Auth::login(User::query()->firstOrFail(), true);

                return 'ok';
            });

            $router->get('/whoami', function () {
                return [
                    'id' => Auth::id(),
                    'via_remember' => Auth::viaRemember(),
                ];
            })->middleware('auth');

            $router->post('/logout', function () {
                Auth::logout();

                return 'ok';
            });

            $router->post('/logout-others', function (Request $request) {
                Auth::logoutOtherDevices($request->input('password'));

                return 'ok';
            })->middleware('auth');
        });

        $router->middleware([EnsureFrontendRequestsAreStateful::class, 'auth:sanctum'])->group(function ($router) {
            $router->post('/api/ping', fn () => 'pong');
            $router->get('/api/me', fn () => [
                'id' => Auth::id(),
                'via_remember' => Auth::guard('web')->viaRemember(),
            ]);
        });
    }

    protected function createUser(string $password = 'secret-password'): User
    {
        $user = new User;
        $user->forceFill([
            'name' => 'Test User',
            'email' => 'test@example.test',
            'password' => bcrypt($password),
        ])->save();

        return $user;
    }
}
