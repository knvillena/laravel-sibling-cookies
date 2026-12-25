<?php

namespace Knvillena\SiblingCookies\Console;

use Fruitcake\Cors\CorsService;
use Illuminate\Console\Command;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Foundation\Http\Kernel as HttpKernel;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Knvillena\SiblingCookies\Auth\SiblingSessionGuard;
use Knvillena\SiblingCookies\Http\Middleware\SiblingPreventRequestForgery;
use Laravel\Sanctum\Http\Middleware\EnsureFrontendRequestsAreStateful;

class CheckCommand extends Command
{
    protected $signature = 'sibling-cookies:check {--origin=* : Frontend origin(s) to check; defaults to app.frontend_url}';

    protected $description = "Check this app's cookie, Sanctum and CORS setup for apps that share a parent domain";

    private bool $failed = false;

    /** @var array<string, string> */
    private array $rememberNames = [];

    public function handle(): int
    {
        $this->failed = false;
        $this->rememberNames = [];

        $origins = array_values(array_filter(
            $this->option('origin') ?: [config('app.frontend_url')]
        ));

        if ($origins === []) {
            $this->result('WARN', 'origins.none', 'No frontend origin; pass --origin or set FRONTEND_URL.');
        }

        $this->checkDomain($origins);
        $this->checkNames();
        $this->checkFlags();
        $this->checkSanctum($origins);
        $this->checkCors($origins);

        $domain = ltrim((string) config('session.domain', ''), '.');
        $appHost = parse_url((string) config('app.url', ''), PHP_URL_HOST) ?: 'this host';
        $scope = $domain !== '' ? $domain : $appHost;

        $sessionCookie = (string) config('session.cookie', '');
        $xsrfCookie = (string) (config('sibling_cookies.xsrf_cookie') ?: 'XSRF-TOKEN');
        $rememberSummary = $this->rememberNames === []
            ? 'none'
            : implode(', ', array_map(
                fn (string $guard, string $name) => "{$guard}={$name}",
                array_keys($this->rememberNames),
                array_values($this->rememberNames),
            ));

        $this->components->info("Effective cookie names: session={$sessionCookie}, xsrf={$xsrfCookie}, remember={$rememberSummary}.");
        $this->components->info("This command sees only this app's configuration. Run it in every app on {$scope} and make sure no two apps print the same name.");

        return $this->failed ? self::FAILURE : self::SUCCESS;
    }

    private function checkDomain(array $origins): void
    {
        $appUrl = (string) config('app.url', '');
        $appHost = strtolower((string) (parse_url($appUrl, PHP_URL_HOST) ?? ''));
        $domain = strtolower(ltrim((string) config('session.domain', ''), '.'));
        $matchesDomain = fn (string $host): bool => $host === $domain || str_ends_with($host, '.'.$domain);

        if ($domain !== '') {
            if ($appHost !== '' && $matchesDomain($appHost)) {
                $this->result('PASS', 'domain.app', "App host {$appHost} matches session domain {$domain}.");
            } else {
                $this->result('FAIL', 'domain.app', "Browsers reject cookies for {$domain} sent from {$appHost}.");
            }
        }

        foreach ($origins as $origin) {
            $originHost = strtolower((string) (parse_url($origin, PHP_URL_HOST) ?? ''));
            $ok = $domain !== ''
                ? ($originHost !== '' && $matchesDomain($originHost))
                : ($originHost !== '' && $originHost === $appHost);

            if ($ok) {
                $this->result('PASS', 'domain.frontend', "SPA at {$origin} can read cookies for ".($domain !== '' ? $domain : $appHost).'.');
            } else {
                $this->result('FAIL', 'domain.frontend', "SPA at {$origin} cannot read the XSRF cookie. Set SESSION_DOMAIN to a parent of both hosts.");
            }
        }

        if ($domain !== '' && ! str_contains($domain, '.')) {
            $this->result('WARN', 'domain.single-label', "Domain={$domain} is a single label; browsers may reject it. Use a registrable domain, or leave SESSION_DOMAIN empty on localhost.");
        }

        if ($domain !== '') {
            $this->components->info("domain.shared Cookies are shared with every host under {$domain}; names below must be unique per app.");
        }
    }

    private function checkNames(): void
    {
        $appHost = strtolower((string) (parse_url((string) config('app.url', ''), PHP_URL_HOST) ?? ''));
        $domain = ltrim((string) config('session.domain', ''), '.');

        $kernel = app(Kernel::class);
        $webGroup = $kernel instanceof HttpKernel ? ($kernel->getMiddlewareGroups()['web'] ?? []) : [];
        $csrfClasses = [];
        foreach ($webGroup as $middleware) {
            if (is_string($middleware) && is_a($middleware, PreventRequestForgery::class, true)) {
                $csrfClasses[] = $middleware;
            }
        }

        $sanctumCsrf = config(
            'sanctum.middleware.validate_csrf_token',
            config('sanctum.middleware.verify_csrf_token', VerifyCsrfToken::class)
        );
        if (is_string($sanctumCsrf) && $sanctumCsrf !== '') {
            $csrfClasses[] = $sanctumCsrf;
        }

        $csrfClasses = array_values(array_unique($csrfClasses));
        $wiringFailed = false;
        foreach ($csrfClasses as $class) {
            if (! (app($class) instanceof SiblingPreventRequestForgery)) {
                $wiringFailed = true;
                $this->result('FAIL', 'xsrf.wiring', "{$class} does not issue the renamed cookie. Extend SiblingPreventRequestForgery instead.");
            }
        }
        if (! $wiringFailed) {
            $this->result('PASS', 'xsrf.wiring', 'CSRF middleware resolves to SiblingPreventRequestForgery.');
        }

        $xsrfCookie = (string) (config('sibling_cookies.xsrf_cookie') ?: 'XSRF-TOKEN');
        $isLocalHost = in_array($appHost, ['localhost', '127.0.0.1', '[::1]', '::1'], true);
        if ($xsrfCookie === 'XSRF-TOKEN' && ($domain !== '' || $isLocalHost)) {
            $scope = $domain !== '' ? $domain : $appHost;
            $this->result('WARN', 'names.xsrf-default', "Every app on {$scope} (or on localhost, ports are ignored) shares XSRF-TOKEN. Set XSRF_COOKIE here and in the frontend.");
        } else {
            $this->result('PASS', 'names.xsrf-default', "XSRF cookie name is {$xsrfCookie}.");
        }

        $sessionCookie = (string) config('session.cookie', '');
        $rememberPrefix = trim((string) config('sibling_cookies.remember_cookie', '')) ?: 'laravel_remember';
        if (in_array($sessionCookie, ['laravel_session', 'laravel-session'], true) || $rememberPrefix === 'laravel_remember') {
            $this->result('WARN', 'names.app-name', 'Name derived from the default APP_NAME; sibling apps probably use the same. Set APP_NAME, or SESSION_COOKIE/REMEMBER_COOKIE.');
        } else {
            $this->result('PASS', 'names.app-name', 'Session and remember cookie names are not using the default APP_NAME.');
        }

        $guardsFailed = false;
        foreach ((array) config('auth.guards', []) as $name => $guardConfig) {
            if (($guardConfig['driver'] ?? null) !== 'session') {
                continue;
            }

            $guard = Auth::guard($name);
            if (method_exists($guard, 'getRecallerName')) {
                $this->rememberNames[$name] = $guard->getRecallerName();
            }

            if (! ($guard instanceof SiblingSessionGuard)) {
                $guardsFailed = true;
                $this->result('FAIL', 'names.guards', "Guard {$name} uses ".get_class($guard).'; its remember cookie keeps the shared name.');
            }
        }
        if (! $guardsFailed) {
            $this->result('PASS', 'names.guards', 'All session guards use SiblingSessionGuard.');
        }

        $allNames = [
            'session' => $sessionCookie,
            'xsrf' => $xsrfCookie,
        ];
        foreach ($this->rememberNames as $guardName => $cookieName) {
            $allNames["remember({$guardName})"] = $cookieName;
        }

        $byCookie = [];
        foreach ($allNames as $label => $cookieName) {
            $byCookie[$cookieName][] = $label;
        }

        $duplicates = false;
        foreach ($byCookie as $cookieName => $labels) {
            if (count($labels) > 1) {
                $duplicates = true;
                $this->result('FAIL', 'names.unique', implode(' and ', $labels)." use the same cookie name ({$cookieName}).");
            }
        }
        if (! $duplicates) {
            $this->result('PASS', 'names.unique', 'Session, XSRF and remember cookie names are distinct.');
        }
    }

    private function checkFlags(): void
    {
        $scheme = strtolower((string) (parse_url((string) config('app.url', ''), PHP_URL_SCHEME) ?? ''));
        $secure = config('session.secure');

        if ($scheme === 'https' && $secure !== true) {
            $this->result('WARN', 'flags.secure', 'Set SESSION_SECURE_COOKIE=true.');
        } elseif ($scheme === 'http' && $secure === true) {
            $this->result('FAIL', 'flags.secure', 'Secure cookies are not stored over plain HTTP.');
        } else {
            $this->result('PASS', 'flags.secure', 'Session secure flag matches app.url scheme.');
        }

        $sameSite = config('session.same_site');
        $sameSiteLower = is_string($sameSite) ? strtolower($sameSite) : null;

        if ($sameSiteLower === 'none' && $secure !== true) {
            $this->result('FAIL', 'flags.same-site', 'SameSite=None requires Secure.');
        } elseif ($sameSiteLower === 'lax') {
            $this->result('PASS', 'flags.same-site', 'Session SameSite is lax.');
        } else {
            $label = $sameSite === null ? 'null' : (string) $sameSite;
            $this->result('WARN', 'flags.same-site', "Sanctum forces lax on API routes; web routes such as /sanctum/csrf-cookie use {$label}, so the cookies end up with mixed SameSite attributes.");
        }
    }

    private function checkSanctum(array $origins): void
    {
        $appUrl = (string) config('app.url', '');
        $stateful = array_values(array_filter((array) config('sanctum.stateful', [])));

        if ($stateful === []) {
            $this->result('FAIL', 'sanctum.stateful', 'No stateful domains; SPA cookie auth never starts.');
        } else {
            $this->result('PASS', 'sanctum.stateful', 'Sanctum stateful domains configured ('.count($stateful).').');
        }

        foreach ($origins as $origin) {
            $request = Request::create($appUrl);
            $request->headers->set('Origin', $origin);

            if (EnsureFrontendRequestsAreStateful::fromFrontend($request)) {
                $this->result('PASS', 'sanctum.origin', "{$origin} is stateful.");
            } else {
                $host = parse_url($origin, PHP_URL_HOST) ?: $origin;
                $port = parse_url($origin, PHP_URL_PORT);
                $hostPort = $port !== null ? "{$host}:{$port}" : $host;
                $this->result('FAIL', 'sanctum.origin', "{$origin} is not stateful. Add {$hostPort} to SANCTUM_STATEFUL_DOMAINS (include the port).");
            }
        }

        foreach ($stateful as $entry) {
            if (! is_string($entry)) {
                continue;
            }

            if (str_contains($entry, '://')) {
                $this->result('WARN', 'sanctum.entries', "Stateful entry '{$entry}' contains a scheme and never matches; remove the scheme.");
            } elseif (str_starts_with($entry, '.')) {
                $this->result('WARN', 'sanctum.entries', "Stateful entry '{$entry}' starts with '.'; not a wildcard here; list each frontend host (with port) instead.");
            } elseif (str_starts_with($entry, '*')) {
                $this->result('WARN', 'sanctum.entries', "Stateful entry '{$entry}' starts with '*'; '*' also matches '/', so referers whose path contains the domain match too.");
            }
        }
    }

    private function checkCors(array $origins): void
    {
        $appUrl = (string) config('app.url', '');

        $originKey = static function (string $url): array {
            $scheme = strtolower((string) (parse_url($url, PHP_URL_SCHEME) ?? ''));
            $host = strtolower((string) (parse_url($url, PHP_URL_HOST) ?? ''));
            $port = parse_url($url, PHP_URL_PORT);
            if ($port === null) {
                $port = match ($scheme) {
                    'https' => 443,
                    'http' => 80,
                    default => null,
                };
            }

            return [$scheme, $host, $port];
        };

        $appOriginKey = $originKey($appUrl);
        $crossOrigins = array_values(array_filter(
            $origins,
            fn (string $origin) => $originKey($origin) !== $appOriginKey,
        ));

        if ($crossOrigins === []) {
            return;
        }

        $corsConfig = (array) config('cors', []);
        $credentials = ($corsConfig['supports_credentials'] ?? false) === true;

        if ($credentials) {
            $this->result('PASS', 'cors.credentials', 'CORS supports_credentials is enabled.');
        } else {
            $this->result('FAIL', 'cors.credentials', 'Browsers drop cookies on cross-origin requests without credentials support.');
        }

        $corsService = new CorsService($corsConfig);
        foreach ($crossOrigins as $origin) {
            $request = Request::create($appUrl);
            $request->headers->set('Origin', $origin);

            if ($corsService->isOriginAllowed($request)) {
                $this->result('PASS', 'cors.origin', "{$origin} is allowed by CORS.");
            } else {
                $this->result('FAIL', 'cors.origin', "{$origin} is not in cors.allowed_origins / patterns.");
            }
        }

        $allowedOrigins = (array) ($corsConfig['allowed_origins'] ?? []);
        if ($credentials && in_array('*', $allowedOrigins, true)) {
            $this->result('WARN', 'cors.any-origin', "With credentials, '*' reflects every Origin. List your frontends.");
        }

        $allowedHeaders = array_map('strtolower', (array) ($corsConfig['allowed_headers'] ?? []));
        if (in_array('*', $allowedHeaders, true) || in_array('x-xsrf-token', $allowedHeaders, true)) {
            $this->result('PASS', 'cors.headers', 'CORS allows X-XSRF-TOKEN header.');
        } else {
            $this->result('FAIL', 'cors.headers', 'Preflight will block the X-XSRF-TOKEN header.');
        }

        $matchesCorsPath = static function (Request $request) use ($corsConfig): bool {
            $paths = (array) ($corsConfig['paths'] ?? []);
            $host = $request->getHost();
            $hostPaths = $paths[$host] ?? array_filter($paths, fn ($path) => is_string($path));

            foreach ($hostPaths as $path) {
                if ($path !== '/') {
                    $path = trim($path, '/');
                }

                if ($request->fullUrlIs($path) || $request->is($path)) {
                    return true;
                }
            }

            return false;
        };

        $appParts = parse_url($appUrl);
        $baseUrl = is_array($appParts) && isset($appParts['scheme'], $appParts['host'])
            ? $appParts['scheme'].'://'.$appParts['host'].(isset($appParts['port']) ? ':'.$appParts['port'] : '')
            : '';

        if (config('sanctum.routes') !== false) {
            $prefix = trim((string) config('sanctum.prefix', 'sanctum'), '/');
            $csrfRequest = Request::create($baseUrl.'/'.$prefix.'/csrf-cookie');

            if ($matchesCorsPath($csrfRequest)) {
                $this->result('PASS', 'cors.csrf-path', "CORS covers /{$prefix}/csrf-cookie.");
            } else {
                $this->result('FAIL', 'cors.csrf-path', "CORS paths do not cover /{$prefix}/csrf-cookie.");
            }
        }

        $uncoveredApiRoutes = [];
        foreach (app('router')->getRoutes() as $route) {
            if (! in_array('api', $route->gatherMiddleware(), true)) {
                continue;
            }

            $uri = ltrim($route->uri(), '/');
            $routeRequest = Request::create($baseUrl.'/'.$uri);

            if (! $matchesCorsPath($routeRequest)) {
                $uncoveredApiRoutes[] = $route->uri();
            }
        }

        $uncoveredApiRoutes = array_values(array_unique($uncoveredApiRoutes));
        if ($uncoveredApiRoutes === []) {
            $this->result('PASS', 'cors.api-paths', 'CORS covers all api routes.');
        } else {
            $listed = implode(', ', array_slice($uncoveredApiRoutes, 0, 5));
            $this->result('WARN', 'cors.api-paths', "Cross-origin calls to these routes get no CORS headers: {$listed}.");
        }
    }

    private function result(string $status, string $id, string $message): void
    {
        if ($status === 'FAIL') {
            $this->failed = true;
        }

        $badge = match ($status) {
            'PASS' => '<fg=green>PASS</>',
            'WARN' => '<fg=yellow>WARN</>',
            'FAIL' => '<fg=red>FAIL</>',
        };

        $this->components->twoColumnDetail("{$id} {$message}", $badge);
    }
}
