# PLAN: `knvillena/laravel-sibling-cookies`

Per-app XSRF and remember-me cookie names for Laravel apps that share a parent cookie domain, plus an Artisan setup checker.

Status: plan only. The package has not been written. Source facts were read in a Laravel 13.40.0 / Sanctum 4.3.3 / laravel/passkeys 0.3.0 install. Paths below are relative to such an app (`vendor/...`) or to the new package root.

Review (2026-11-28): drafted by Opus at medium effort. F1–F10, F14, F15, F17 and F18 were then spot-checked against the same installed source (F9 includes Sanctum's shipped config; F7, F15 and F18 by excerpt). The other findings were not re-checked. Edited after review: the test environment note (section 10), the CI audit step (section 11) and the per-environment note (section 12).

Verification (2026-11-28): the cookie collisions were reproduced in scratch apps and the draft's open source questions were checked (section 2). Sections 1, 2, 3.2, 6, 9–12, 15 and 16 were updated with the results.

---

## 1. Summary

When several Laravel apps live on one parent domain (`myapp.domain.com`, `secondapp.domain.com`) and set `SESSION_DOMAIN=.domain.com` so their SPAs can read cookies, every app issues cookies with the same names to the same domain:

- `XSRF-TOKEN`. Each app encrypts it with its own `APP_KEY`. When Laravel checks the token and the SPA sends a sibling's token, decryption fails, and the request ends in 419 "CSRF token mismatch". Not every setup checks the token (see "Who needs it").
- `remember_web_<sha1>`. The name is identical in every app that uses the `web` guard. Signing in with "remember me" on one app overwrites the other app's cookie, which then silently loses remember-me.
- `laravel-session`, when `APP_NAME` was never changed. Sessions overwrite each other.

The package does three things:

1. It issues the XSRF cookie under a configurable per-app name. This takes effect in the `web` group and in Sanctum's stateful pipeline with no edits to `bootstrap/app.php` or `config/sanctum.php`.
2. It issues the remember-me cookie under a per-app name. Existing logged-in sessions survive the upgrade.
3. It adds `php artisan sibling-cookies:check`, which checks this app's cookie domain, Sanctum stateful domains, CORS, cookie flags and names.

### Who needs it

For the XSRF cookie name. Laravel 13 accepts `Sec-Fetch-Site: same-origin` without checking the token, so only some setups are affected:

- A SPA whose API is on a sibling host (`app.domain.com` calling `api.domain.com`), unless `allowSameSite` is on.
- Nested cookie domains (`.domain.com` and `.staging.domain.com`) with the API on a sibling host. The deeper app can see two `XSRF-TOKEN` cookies and stay on 419 until cookies are cleared.
- Plain-HTTP local development on non-localhost hosts (`http://myapp.test`). Chromium sends no `Sec-Fetch-Site` header there, so the token is checked.
- SPA and API on different `localhost` ports: Chromium sends `same-site`, so the token is checked. Cookies are not isolated by port (RFC 6265 section 8.5; not tested), so `XSRF-TOKEN` is expected to collide even without `SESSION_DOMAIN`.
- Anyone who does not want to trust every sibling subdomain. This includes setups with user-content subdomains or third-party apps under the same parent.

For the remember-me cookie name:

- Apps that share a cookie domain and use remember-me. `allowSameSite` does not change the cookie name.

### Who does not need it

- One app per registrable domain, or apps that do not set `SESSION_DOMAIN` and do not share a host.
- APIs that use only bearer tokens (no cookies).
- For the XSRF part only: apps that serve page and API from one HTTPS host (for example Inertia, or Blade with axios), in browsers that send `Sec-Fetch-Site` (tested: Chromium 159).
- HTTPS-only setups that accept `preventRequestForgery(allowSameSite: true)` and do not use remember-me. In `PreventRequestForgery::handle()` → `hasValidOrigin()`, a request with `Sec-Fetch-Site: same-site` passes without a token when `allowSameSite` is on, so the XSRF mismatch disappears. The cost is that every sibling subdomain is trusted to make state-changing requests. The README must state this alternative and its cost plainly.

---

## 2. Verified findings that shape the design

All files are under `vendor/laravel/framework/src/Illuminate/` unless marked `sanctum/` (= `vendor/laravel/sanctum/src/`).

| # | Finding | Where |
|---|---|---|
| F1 | `newCookie($request, $config)` is `protected` and hard-codes `'XSRF-TOKEN'`. It builds the cookie from `config('session')` (lifetime, path, domain, secure, httpOnly=false, raw=false, same_site, partitioned). | `Foundation/Http/Middleware/PreventRequestForgery.php::newCookie()` |
| F2 | `serialized()` calls `EncryptCookies::serialized('XSRF-TOKEN')`. That method ignores its argument and returns the global `static::$serialize`, so renaming the cookie needs no `serialized()` override. | `PreventRequestForgery::serialized()`, `Cookie/Middleware/EncryptCookies.php::serialized($name)` (line ~240) |
| F3 | The `X-XSRF-TOKEN` header is decrypted and then `CookieValuePrefix::remove()` drops the first 41 characters without checking the cookie name, so the header works for any cookie name. The cookie prefix HMAC uses the cookie name, but only `EncryptCookies` checks it, on incoming cookies. | `PreventRequestForgery::getTokenFromRequest()`, `Cookie/CookieValuePrefix.php` |
| F4 | `handle()` skips the token check for read verbs, during unit tests (`runningInConsole() && runningUnitTests()`, i.e. `$app['env'] === 'testing'`), for excluded paths, for valid `Sec-Fetch-Site` (`same-origin`, or `same-site` with `allowSameSite`), or when tokens match. The cookie is still added to the response on every passing path. | `PreventRequestForgery::handle()`, `runningUnitTests()`, `Foundation/Application.php::runningUnitTests()` |
| F5 | `$neverVerify`, `$allowSameSite` and `$originOnly` are `protected static` on the base class, and `Middleware::preventRequestForgery(except:, originOnly:, allowSameSite:)` sets them on `PreventRequestForgery` directly. A subclass that does **not** redeclare them shares them. If it redeclares them, the app's `bootstrap/app.php` settings stop applying. | `PreventRequestForgery` properties; `Foundation/Configuration/Middleware.php::preventRequestForgery()` |
| F6 | The default `web` group contains `PreventRequestForgery::class` by class name. `withMiddleware()` applies groups in an `afterResolving(HttpKernel::class)` callback. | `Foundation/Configuration/Middleware.php::getMiddlewareGroups()`, `Foundation/Configuration/ApplicationBuilder.php::withMiddleware()` |
| F7 | Pipelines resolve string middleware through the container (`$this->getContainer()->make($name)`), so a container binding on the class name swaps the instance wherever that name is used. | `Pipeline/Pipeline.php` (line ~208) |
| F8 | Route-level `withoutMiddleware()` also excludes subclasses (`ReflectionClass::isSubclassOf`). `Broadcast::routes()` uses `withoutMiddleware([PreventRequestForgery::class])`. | `Routing/Router.php::resolveMiddleware()`, `Broadcasting/BroadcastManager.php::routes()`, `userRoutes()` |
| F9 | `ValidateCsrfToken` and `VerifyCsrfToken` are deprecated empty subclasses of `PreventRequestForgery`. Sanctum's shipped config uses `ValidateCsrfToken::class` for `validate_csrf_token`. | `Foundation/Http/Middleware/ValidateCsrfToken.php`, `VerifyCsrfToken.php`, `vendor/laravel/sanctum/config/sanctum.php` |
| F10 | Sanctum builds its own `Pipeline` for frontend requests: `EncryptCookies`, `AddQueuedCookiesToResponse`, `StartSession`, `config('sanctum.middleware.validate_csrf_token', config('sanctum.middleware.verify_csrf_token', VerifyCsrfToken::class))`, then `authenticate_session`. Route-level `withoutMiddleware()` does **not** reach this inner pipeline. Only the static `except()` list applies there. | `sanctum/Http/Middleware/EnsureFrontendRequestsAreStateful.php::handle()`, `frontendMiddleware()` |
| F11 | `fromFrontend($request)` is `public static`. It takes `Referer`, falling back to `Origin`, strips `https://` and `http://`, appends a trailing `/`, and matches against `trim($entry).'/*'` with `Str::is`. The placeholder `Sanctum::$currentRequestHostPlaceholder` becomes `$request->getHttpHost()`. | same file, `fromFrontend()` |
| F12 | In `Str::is`, `*` becomes `.*`, which also matches `/`. A stateful entry `*.domain.com` therefore also matches a referer such as `evil.example/x.domain.com/`. An entry that includes a scheme never matches, because only the request side has its scheme stripped. An entry `domain.com` does not match `domain.com:3000`. | `Support/Str.php::is()` |
| F13 | `configureSecureCookieSessions()` forces `session.http_only=true` and `session.same_site='lax'` at runtime on every request that passes through `EnsureFrontendRequestsAreStateful`. Web-group routes such as `/sanctum/csrf-cookie` (registered with `->middleware('web')`) use the configured value. | `EnsureFrontendRequestsAreStateful::configureSecureCookieSessions()`, `sanctum/SanctumServiceProvider.php::defineRoutes()` |
| F14 | `SessionGuard::getName()` returns `'login_'.$name.'_'.sha1(static::class)`, which is the session key for the user id. `getRecallerName()` returns `'remember_'.$name.'_'.sha1(static::class)`. **A subclass changes the sha1 in both.** | `Auth/SessionGuard.php::getName()`, `getRecallerName()` |
| F15 | Every recaller read, write, forget and requeue goes through `getRecallerName()`: `recaller()`, `createRecaller()`, `clearUserDataFromStorage()` (forgets only if the cookie decrypted for this app), and `logoutOtherDevices()`. `user()` reads the session key via `getName()`, falls back to the recaller, then calls `updateSession()` and `regenerate(true)`. | `Auth/SessionGuard.php` |
| F16 | `Session\Store::regenerate()` also calls `regenerateToken()`, so each login, including a remember-cookie login, gets a new CSRF token. | `Session/Store.php::regenerate()` |
| F17 | The framework's `AuthenticateSession` reads `$this->guard()->getRecallerName()` and session key `password_hash_{defaultDriver}`. Sanctum's `AuthenticateSession` keeps guards that are `instanceof SessionGuard` and uses `hashPasswordForCookie()`, which depends on `hashKey` (`app.key`). | `Session/Middleware/AuthenticateSession.php::handle()`, `sanctum/Http/Middleware/AuthenticateSession.php::handle()` |
| F18 | `AuthManager::resolve()` checks `customCreators[$driver]` **before** the built-in `create{Driver}Driver`, so `extend('session', ...)` replaces the built-in session driver. `createSessionDriver()` hard-codes `new SessionGuard(...)` with `rehashOnLogin`, `timeboxDuration` and `hashKey`, then sets the cookie jar, the dispatcher, `refresh('request', ...)` and the optional `remember` minutes. `extend()` binds non-static closures to the manager; static closures are allowed. | `Auth/AuthManager.php::resolve()`, `createSessionDriver()`, `extend()`, `Support/RebindsCallbacksToSelf.php` |
| F19 | Sanctum's guard calls `$this->auth->guard($guard)->user()` for each `config('sanctum.guard')` entry, so a subclassed web guard is used transparently. | `sanctum/Guard.php::__invoke()` |
| F20 | laravel/passkeys calls `Auth::guard(config('passkeys.guard'))`, requires `StatefulGuard`, and calls `login($user, $request->remember())`. It works with a subclass. | `vendor/laravel/passkeys/src/Http/Controllers/PasskeyLoginController.php` |
| F21 | The cookie jar's default path, domain, secure and same_site come from `config('session')` when the jar is first resolved. `forget()` uses those defaults. | `Cookie/CookieServiceProvider.php`, `Cookie/CookieJar.php::make()`, `forget()`, `getPathAndDomain()` |
| F22 | `EncryptCookies` decrypts every incoming cookie and sets it to `null` on `DecryptException`. A sibling's same-named cookie therefore reads as absent. | `Cookie/Middleware/EncryptCookies.php::decrypt()` |
| F23 | The session cookie name defaults to `Str::slug(APP_NAME).'-session'`. The framework config has `app.frontend_url` (`FRONTEND_URL`, default `http://localhost:3000`). The default CORS config has `paths ['api/*','sanctum/csrf-cookie']` and `supports_credentials false`. | `vendor/laravel/framework/config/session.php`, `config/app.php`, `config/cors.php` |
| F24 | `CorsService::__construct(array $options)` and `isOriginAllowed(Request)` are public. With `allowed_origins ['*']` and `supports_credentials true`, the service reflects any request `Origin`. `HandleCors::hasMatchingPath()` is protected; it uses `getPathsByHost($host)`, then `fullUrlIs($path) \|\| is($path)`. | `vendor/fruitcake/php-cors/src/CorsService.php`, `Http/Middleware/HandleCors.php` |
| F25 | `SessionGuard::$rememberDuration` defaults to 576000 minutes (400 days). | `Auth/SessionGuard.php` |
| F26 | The test lifecycle calls `PreventRequestForgery::flushState()`. `withoutMiddleware($class)` in tests binds a pass-through instance for that class name. | `Foundation/Testing/Concerns/InteractsWithTestCaseLifecycle.php`, `Foundation/Testing/Concerns/MakesHttpRequests.php::withoutMiddleware()` |
| F27 | `ServiceProvider::callAfterResolving()` registers an `afterResolving` callback and also runs it immediately if the service is already resolved. | `Support/ServiceProvider.php` |
| F28 | `laravel/framework` 13.x requires `php ^8.3`. | `vendor/laravel/framework/composer.json` |

### Source checks after the draft (2026-11-28)

| Item | Result |
|---|---|
| Laravel 13.0.0 | `PreventRequestForgery` is identical to 13.40.0 and is in the `web` group. `createSessionDriver()`, the guard constructor arguments the design passes and both name methods match. |
| Laravel 13.44.1 (newest) | `PreventRequestForgery`, `AuthManager` and the framework `AuthenticateSession` are unchanged from 13.40.0. `SessionGuard` only adds a `password_hash_` forget. |
| Sanctum 4.5.0 (newest) | `EnsureFrontendRequestsAreStateful` is unchanged from 4.3.3. Its other files were not compared. |
| Testbench 11.6.1 | Builds the `web` group from `new Middleware`, so it is the framework default (F6). Its `ValidateCsrfToken::flushState()` resets the same static properties. `loadLaravelMigrations()` exists. |
| Fortify 1.44.0 (source only) | Binds `StatefulGuard` to `Auth::guard(config('fortify.guard'))` and logs in with `remember`, also after two-factor. No cookie names are hard-coded. |
| axios 1.21.0 | Sends the XSRF header only if `withXSRFToken === true`, or if it is unset and the URL is same-origin. |

### Browser checks (2026-11-28)

Scratch apps on Laravel 13.44.1 with Sanctum, without the package, in Chromium 159 headless. The apps shared `.domain.test` over HTTPS.

| Setup | Result |
|---|---|
| Page and API on one host | No 419 after switching apps (`same-origin`). |
| API on a sibling host | 419 after switching apps. Repeated writes kept failing. A GET through that API, or `/sanctum/csrf-cookie`, issued the cookie again and the next write passed. |
| Nested domains: `.domain.test` signed in first, then `.staging.domain.test` | The staging page saw two `XSRF-TOKEN` cookies. Login stayed on 419, also after new CSRF cookie requests, until all cookies were cleared. |
| Sibling host with `allowSameSite: true` | No 419. Remember-me still collided. |
| Remember-me with two apps | One `remember_web_*` cookie remained. The first app returned 401 once its session cookie was removed; the second signed in through remember-me. |

`Sec-Fetch-Site` was sent over HTTPS (`same-origin`, `same-site`, `cross-site`) and over HTTP on `localhost` and `*.localhost`. It was absent over HTTP on `.test` hosts.

### Unverified (must be checked during implementation)

- The package itself: no class in section 8 has been written or run.
- Firefox and Safari.
- A real Fortify login.
- Whether `allowSameSite` also clears the nested-domain case.
- The axios version that introduced `withXSRFToken` (1.6.2 according to its documentation).
- Laravel Echo with pusher-js uses its own authorizer, which does not read `XSRF-TOKEN` unless configured.
- Option names in Nuxt/Next Sanctum modules, and Livewire sending `_token`.

---

## 3. Design decisions

### 3.1 XSRF cookie name: automatic container binding

The package subclasses `PreventRequestForgery` and overrides only `newCookie()`. The override calls `parent::newCookie()` and copies every attribute into a new cookie that carries the configured name, so future framework changes to cookie attributes carry over.

The subclass must not redeclare any static property (F5) and must not override `serialized()` (F2).

**Wiring: automatic, not an explicit line in `bootstrap/app.php`.** In `register()`, the provider binds three class names to the subclass: `PreventRequestForgery::class`, `ValidateCsrfToken::class` and `VerifyCsrfToken::class`. Reasons:

- **Both places are covered with one mechanism.** The `web` group names `PreventRequestForgery` (F6). Sanctum's config names `ValidateCsrfToken` by default (F9), or `VerifyCsrfToken` in older published configs.- **Boot order does not matter.** The binding is read lazily when the pipeline resolves the middleware (F7). That happens long after providers boot and after `withMiddleware()` has set the groups. The package never edits middleware groups, so it does not race the `afterResolving(HttpKernel)` callback.
- **Config caching is unaffected.** No config is changed at runtime. The cookie name is read through `config()` at request time.
- **Class names stay the same.** `withoutMiddleware(PreventRequestForgery::class)` (F8, broadcasting), `preventRequestForgery(except:, allowSameSite:)` (F5), test-time `withoutMiddleware()` (F26) and `PreventRequestForgery::flushState()` all keep working unchanged.

Limit: an app that points Sanctum, or replaces the web entry, at its **own** subclass, such as `App\Http\Middleware\VerifyCsrfToken`, is not covered. The checker reports this as FAIL (`xsrf.wiring`), and the README tells such apps to extend the package class instead.

The explicit alternative would be `$middleware->web(replace: [...])` plus an edit to `config/sanctum.php`. It was rejected as the default because it needs two edits and forgetting either one reproduces the bug. The README still documents it for people who prefer explicit wiring.

### 3.2 Remember-me cookie name: override the built-in `session` driver with a subclass

**Rejected: renaming the guard** (for example `web` to `myapp`). It changes `getName()` (`login_*`), `password_hash_*` and the recaller name together, so every active session is signed out on deploy. It also requires edits to:

- `auth.defaults.guard`
- every `auth.guards.*` reference
- `sanctum.guard`
- `passkeys.guard`
- `fortify.guard`
- every `auth:web` / `Auth::guard('web')` / `guard:web` usage

That is documentation, not a package.

**Rejected: rewriting cookie names in middleware.** It fights `EncryptCookies`, because the prefix HMAC includes the cookie name (F3).

**Chosen: `SiblingSessionGuard extends SessionGuard`**, registered with `Auth::extend('session', ...)` so that every guard using `'driver' => 'session'` gets it with no config edits (F18).

- **Yes, changing the guard class changes the sha1** in both `getName()` and `getRecallerName()` (F14). The subclass therefore overrides **both**:
  - `getName()` returns exactly what the parent returns for `SessionGuard`: `'login_'.$this->name.'_'.sha1(SessionGuard::class)`. **This override is required.** Without it, every logged-in user is signed out on upgrade, because the session key changes.
  - `getRecallerName()` returns `config('sibling_cookies.remember_cookie').'_'.$this->name`, for example `myapp_remember_web`.
- Interactions (all through `getRecallerName()` / `getName()`, F15–F20):
  - **Sanctum's stateful guard** uses `auth()->guard('web')->user()`, so the remember cookie works on API routes through the stateful pipeline.
  - **Framework `AuthenticateSession`** reads the renamed recaller cookie for `viaRemember`.
  - **Sanctum `AuthenticateSession`** keeps the guard (`instanceof SessionGuard`). `hashPasswordForCookie()` keeps working only because the factory passes `hashKey: config('app.key')`. If it were missing, every request after login would be signed out, so a test pins this.
  - **Logout** forgets the new name only, and only when this app's cookie decrypted. A sibling's cookie is left alone, which is correct.
  - **`logoutOtherDevices()`** requeues under the new name.
  - **Remember sign-in on a fresh session**: `user()` finds no session id, reads the recaller under the new name, calls `updateSession()`, regenerates the session (and, per F16, the CSRF token), and fires `Login`.
  - **laravel/passkeys** is verified to call `login($user, $remember)`.
  - **Fortify** 1.44.0 logs in through the configured guard with `remember` (checked in source only, section 2).
- **On upgrade:**
  - Logged-in sessions survive, because the session key is unchanged.
  - Old `remember_web_<sha1>` cookies are no longer read. Users who rely only on remember-me, with an expired session, must sign in once.
  - The old cookie stays in the browser until it expires (up to 400 days, F25). This is harmless, and the package must not delete it, because it may belong to a sibling app.
  - No fallback read of the legacy name in v1 (decision Q4).
- **Factory duplication:** the `extend('session')` closure repeats the body of `createSessionDriver()` with the subclass (F18). This is the main maintenance risk (R1). Tests pin each forwarded setting through observable behaviour.

### 3.3 Config defaults

- `xsrf_cookie`: `env('XSRF_COOKIE', 'XSRF-TOKEN')`. **Default: unchanged `XSRF-TOKEN`** (decision Q1). The XSRF name is a contract between two repos. Deriving it from `APP_NAME` means that renaming the app quietly breaks the frontend with 419s. With the unchanged default, installing the package leaves the XSRF cookie as it was until `XSRF_COOKIE` is set in both repos, and the checker warns while the default is in use on a shared domain. The remember-me cookie is renamed as soon as the package is installed.
- `remember_cookie`: `env('REMEMBER_COOKIE', Str::slug((string) env('APP_NAME', 'laravel'), '_').'_remember')`. The remember cookie is backend-only and HttpOnly, so a derived default is safe. Its only cost is the one-time loss of remember cookies described above.

### 3.4 Sanctum dependency

Require `laravel/sanctum: ^4.0` (decision Q3). The target audience is Sanctum SPAs, and requiring it keeps the checker free of `class_exists` branches.

---

## 4. Package name

Availability was checked on 2026-11-28 via `https://repo.packagist.org/p2/<name>.json` (all returned 404, i.e. not taken) and `https://github.com/knvillena/<name>` (all 404). Nothing was reserved.

| Name | Packagist | GitHub | Note |
|---|---|---|---|
| `knvillena/laravel-sibling-cookies` | free | free | **Recommended.** Describes the problem: apps that are siblings under one domain. |
| `knvillena/sanctum-sibling-cookies` | free | free | Narrower; also fits non-Sanctum web apps less well. |
| `knvillena/laravel-scoped-cookies` | free | free | "Scoped" suggests the cookie `Domain` attribute, which the package does not change. |
| `knvillena/sanctum-subdomain-cookies` | free | (not checked) | |
| `knvillena/laravel-cookie-scope` | free | (not checked) | |

PHP namespace: `Knvillena\SiblingCookies`. Config key: `sibling_cookies`. Command: `sibling-cookies:check`.

---

## 5. Directory layout

```
laravel-sibling-cookies/
├── .github/workflows/tests.yml
├── config/sibling_cookies.php
├── src/
│   ├── SiblingCookiesServiceProvider.php
│   ├── Http/Middleware/SiblingPreventRequestForgery.php
│   ├── Auth/SiblingSessionGuard.php
│   └── Console/CheckCommand.php
├── tests/
│   ├── Pest.php
│   ├── TestCase.php
│   ├── XsrfCookieTest.php
│   ├── RememberCookieTest.php
│   └── CheckCommandTest.php
├── .gitattributes        (export-ignore: /tests /.github /phpunit.xml /PLAN.md)
├── .gitignore            (/vendor, composer.lock, .phpunit.cache)
├── phpunit.xml
├── composer.json
├── CHANGELOG.md
├── LICENSE               (MIT, "Copyright (c) 2026 knvillena")
└── README.md
```

No facade, helper file, contracts or check objects.

---

## 6. composer.json

```json
{
    "name": "knvillena/laravel-sibling-cookies",
    "description": "Per-app XSRF and remember-me cookie names for Laravel apps that share a parent cookie domain, plus a setup checker.",
    "keywords": ["laravel", "sanctum", "csrf", "xsrf", "cookies", "subdomain", "spa"],
    "license": "MIT",
    "homepage": "https://github.com/knvillena/laravel-sibling-cookies",
    "authors": [{ "name": "knvillena", "homepage": "https://github.com/knvillena" }],
    "support": {
        "issues": "https://github.com/knvillena/laravel-sibling-cookies/issues",
        "source": "https://github.com/knvillena/laravel-sibling-cookies"
    },
    "require": {
        "php": "^8.3",
        "laravel/framework": "^13.0",
        "laravel/sanctum": "^4.0"
    },
    "require-dev": {
        "orchestra/testbench": "^11.0",
        "pestphp/pest": "^4.4|^5.0"
    },
    "autoload": { "psr-4": { "Knvillena\\SiblingCookies\\": "src/" } },
    "autoload-dev": { "psr-4": { "Knvillena\\SiblingCookies\\Tests\\": "tests/" } },
    "extra": { "laravel": { "providers": ["Knvillena\\SiblingCookies\\SiblingCookiesServiceProvider"] } },
    "scripts": { "test": "pest" },
    "config": { "allow-plugins": { "pestphp/pest-plugin": true }, "sort-packages": true },
    "minimum-stability": "stable",
    "prefer-stable": true
}
```

- No email anywhere.
- `php ^8.3` matches Laravel 13 (F28).
- Pest 5 needs PHP ^8.4, so `^4.4|^5.0` lets PHP 8.3 CI resolve Pest 4. (Packagist data: pest 5.x `php ^8.4`; pest-plugin-laravel 4.1 supports PHP ^8.3 with Laravel ^13.0.)
- `pest-plugin-laravel` is not needed; the tests call `$this->get()` on the Testbench case.
- A Composer 2.11.3 dry run with the platform set to PHP 8.3.0 resolved both ends (2026-11-28): Pest 4.4.0 with Testbench 11.0.0 for lowest, Pest 4.7.8 for newest. The tests have not run on PHP 8.3.
- Testbench 11.x requires Laravel ^13.x minors (11.3.0 needs ^13.32.0). The `prefer-lowest` dry run picked Testbench 11.0.0.

---

## 7. Config file: `config/sibling_cookies.php`

```php
use Illuminate\Support\Str;

return [
    // Name of the cookie that carries the CSRF token to the SPA. Must match the
    // frontend's xsrfCookieName. Give every app on the shared domain its own value.
    'xsrf_cookie' => env('XSRF_COOKIE', 'XSRF-TOKEN'),

    // Prefix of the remember-me cookie; the guard name is appended ("_web").
    'remember_cookie' => env('REMEMBER_COOKIE', Str::slug((string) env('APP_NAME', 'laravel'), '_').'_remember'),
];
```

`env()` is called only in this file, following the project's config rule. Caching works because `mergeConfigFrom()` runs during `config:cache` and is skipped when the config is already cached.

---

## 8. Classes and method signatures

### 8.1 `Knvillena\SiblingCookies\SiblingCookiesServiceProvider extends Illuminate\Support\ServiceProvider`

```php
public function register(): void
public function boot(): void
```

**`register()`:**

1. `$this->mergeConfigFrom(__DIR__.'/../config/sibling_cookies.php', 'sibling_cookies');`
2. Bind each of `PreventRequestForgery::class`, `ValidateCsrfToken::class` and `VerifyCsrfToken::class` with `$this->app->bind($abstract, SiblingPreventRequestForgery::class)`. Not a singleton, matching how middleware is normally built. There is no recursion, because the subclass itself has no binding.
3. Register the guard driver with `$this->callAfterResolving('auth', function (AuthManager $auth) { $auth->extend('session', function ($app, string $name, array $config) use ($auth) { ... }); })`. `callAfterResolving` also covers the case where `auth` was already resolved (F27). Registering in `register()` rather than `boot()` means that a guard resolved by another provider's `boot()` already uses the subclass. The closure body mirrors `AuthManager::createSessionDriver()` (F18):
   - `new SiblingSessionGuard($name, $auth->createUserProvider($config['provider'] ?? null), $app['session.store'], rehashOnLogin: $app['config']->get('hashing.rehash_on_login', true), timeboxDuration: $app['config']->get('auth.timebox_duration', 200000), hashKey: $app['config']->get('app.key'))`
   - `setCookieJar($app['cookie'])`
   - `setDispatcher($app['events'])`
   - `setRequest($app->refresh('request', $guard, 'setRequest'))`
   - `setRememberDuration($config['remember'])` when the key is set.

   Add one comment saying that this mirrors `createSessionDriver()` and must be re-checked on framework upgrades.

**`boot()`:**

- `$this->publishes([__DIR__.'/../config/sibling_cookies.php' => config_path('sibling_cookies.php')], 'sibling-cookies-config');`
- `if ($this->app->runningInConsole()) { $this->commands([CheckCommand::class]); }`

### 8.2 `Knvillena\SiblingCookies\Http\Middleware\SiblingPreventRequestForgery extends Illuminate\Foundation\Http\Middleware\PreventRequestForgery`

```php
protected function newCookie($request, $config)   // signature identical to the parent (untyped)
```

The body takes `$cookie = parent::newCookie($request, $config)` and returns `new Cookie(config('sibling_cookies.xsrf_cookie'), $cookie->getValue(), $cookie->getExpiresTime(), $cookie->getPath(), $cookie->getDomain(), $cookie->isSecure(), $cookie->isHttpOnly(), $cookie->isRaw(), $cookie->getSameSite(), $cookie->isPartitioned())`. Symfony's `Cookie` has no `withName()`. Nothing else in the class: no static properties, no `serialized()` override.

### 8.3 `Knvillena\SiblingCookies\Auth\SiblingSessionGuard extends Illuminate\Auth\SessionGuard`

```php
public function getName(): string          // 'login_'.$this->name.'_'.sha1(SessionGuard::class)
public function getRecallerName(): string  // config('sibling_cookies.remember_cookie').'_'.$this->name
```

Adding a return type where the parent has none is allowed (covariance). Add one short comment on `getName()` saying it keeps the parent's session key so that upgrading does not sign anyone out.

### 8.4 `Knvillena\SiblingCookies\Console\CheckCommand extends Illuminate\Console\Command`

```php
protected $signature = 'sibling-cookies:check {--origin=* : Frontend origin(s) to check; defaults to app.frontend_url}';
protected $description = 'Check this app\'s cookie, Sanctum and CORS setup for apps that share a parent domain';

public function handle(): int
private function checkDomain(array $origins): void
private function checkNames(): void
private function checkFlags(): void
private function checkSanctum(array $origins): void
private function checkCors(array $origins): void
private function result(string $status, string $id, string $message): void   // prints and records FAIL
```

Output uses one `$this->components->twoColumnDetail("<id> <message>", '<fg=green>PASS</>' | '<fg=yellow>WARN</>' | '<fg=red>FAIL</>')` line per check, plus INFO lines (`$this->components->info()`) that do not affect the exit code.

**Exit code:** `Command::FAILURE` (1) if any FAIL was recorded, otherwise `Command::SUCCESS` (0). WARNs do not fail. A `--strict` flag is deferred (Q8).

**Inputs:**

- `$appUrl = config('app.url')`; `$appHost = parse_url($appUrl, PHP_URL_HOST)`
- `$domain = ltrim((string) config('session.domain'), '.')`, empty meaning host-only
- `$origins = $this->option('origin') ?: array_filter([config('app.frontend_url')])`

Domain matching is an inline closure: `$host === $domain || str_ends_with($host, '.'.$domain)`. An origin is "cross-origin" when its scheme, host and port differ from `app.url`'s.

**Last line of output (always INFO):**

```
Effective cookie names: session=<session.cookie>, xsrf=<xsrf_cookie>, remember=<name per session guard>.
This command sees only this app's configuration. Run it in every app on <domain> and make sure no two apps print the same name.
```

#### Check table

| ID | Condition | PASS | WARN | FAIL | Message (essence) |
|---|---|---|---|---|---|
| `domain.app` | `$domain` set | app host domain-matches | — | app host does not domain-match | "Browsers reject cookies for `<domain>` sent from `<appHost>`." |
| `domain.frontend` | per origin | origin host domain-matches `$domain` (or equals the app host when `$domain` is empty) | — | otherwise | "SPA at `<origin>` cannot read the XSRF cookie. Set SESSION_DOMAIN to a parent of both hosts." |
| `domain.single-label` | `$domain` set and has no `.` | — | yes | — | "Domain=`<domain>` is a single label; browsers may reject it. Use a registrable domain, or leave SESSION_DOMAIN empty on localhost." |
| `domain.shared` | `$domain` set | INFO only | | | "Cookies are shared with every host under `<domain>`; names below must be unique per app." |
| `xsrf.wiring` | each `web` group entry that `is_a(..., PreventRequestForgery::class, true)`, plus the Sanctum CSRF class resolved exactly as in F10 | every one resolves (`app($class)`) to `instanceof SiblingPreventRequestForgery` | — | any does not | "`<class>` does not issue the renamed cookie. Extend `SiblingPreventRequestForgery` instead." The web group comes from `app(\Illuminate\Contracts\Http\Kernel::class)->getMiddlewareGroups()['web']`; resolving the kernel triggers `withMiddleware()` in console. |
| `names.xsrf-default` | `xsrf_cookie === 'XSRF-TOKEN'` | name customised, or neither condition below holds | `$domain` set, or app host is `localhost`/`127.0.0.1`/`[::1]` | — | "Every app on `<domain>` (or on localhost, ports are ignored) shares XSRF-TOKEN. Set XSRF_COOKIE here and in the frontend." |
| `names.app-name` | `session.cookie === 'laravel-session'` or `remember_cookie === 'laravel_remember'` | no | yes | — | "Name derived from the default APP_NAME; sibling apps probably use the same. Set APP_NAME, or SESSION_COOKIE/REMEMBER_COOKIE." |
| `names.unique` | session, XSRF and each remember name | all distinct | — | duplicates | "`<a>` and `<b>` use the same cookie name." |
| `names.guards` | every `auth.guards.*` with `driver === 'session'` | `Auth::guard($name) instanceof SiblingSessionGuard` | — | otherwise | "Guard `<name>` uses `<class>`; its remember cookie keeps the shared name." (Catches another package that also overrides the `session` driver.) |
| `flags.secure` | `app.url` scheme vs `session.secure` | https and `true`, or http and not `true` | https and not `true` | http and `true` | WARN: "Set SESSION_SECURE_COOKIE=true." FAIL: "Secure cookies are not stored over plain HTTP." |
| `flags.same-site` | `session.same_site` | `'lax'` | `'strict'`, `null`, or `'none'` with secure | `'none'` without secure | "Sanctum forces lax on API routes (F13); web routes such as /sanctum/csrf-cookie use `<value>`, so the cookies end up with mixed SameSite attributes." FAIL: "SameSite=None requires Secure." |
| `sanctum.stateful` | `array_filter(config('sanctum.stateful', []))` | non-empty | — | empty | "No stateful domains; SPA cookie auth never starts." |
| `sanctum.origin` | per origin: `EnsureFrontendRequestsAreStateful::fromFrontend($request)` with `$request = Request::create($appUrl)` and `Origin: <origin>` | true | — | false | "`<origin>` is not stateful. Add `<host[:port]>` to SANCTUM_STATEFUL_DOMAINS (include the port)." This calls Sanctum's own code. |
| `sanctum.entries` | per entry | — | contains `://` ("never matches; remove the scheme"), starts with `.` ("not a wildcard here; use `*.domain.com`"), or starts with `*` ("`*` also matches `/`, so referers whose path contains the domain match too", F12) | — | as listed |
| `cors.credentials` | any cross-origin origin | `cors.supports_credentials === true` or no cross-origin origin | — | false | "Browsers drop cookies on cross-origin requests without credentials support." |
| `cors.origin` | per cross-origin origin: `(new CorsService(config('cors', [])))->isOriginAllowed($request)` with an `Origin` header | allowed | — | not allowed | "`<origin>` is not in cors.allowed_origins / patterns." |
| `cors.any-origin` | `'*'` in `allowed_origins` and credentials on | — | yes | — | "With credentials, '*' reflects every Origin (F24). List your frontends." |
| `cors.headers` | `allowed_headers` | contains `*` or (case-insensitive) `x-xsrf-token` | — | otherwise | "Preflight will block the X-XSRF-TOKEN header." |
| `cors.csrf-path` | when `config('sanctum.routes') !== false`: request for `$appUrl.'/'.config('sanctum.prefix','sanctum').'/csrf-cookie'` | covered | — | not covered | Path matching replicates `HandleCors::hasMatchingPath()` (F24) in about 5 lines: pick paths by host or string paths, `trim($p,'/')` unless `/`, `fullUrlIs \|\| is`. |
| `cors.api-paths` | each route whose `gatherMiddleware()` contains `api` | all covered | lists up to 5 uncovered URIs | — | "Cross-origin calls to these routes get no CORS headers." |

`sanctum.origin`, `domain.frontend` and the CORS origin checks need at least one origin. If there is none, emit a single WARN `origins.none`: "No frontend origin; pass --origin or set FRONTEND_URL." CORS checks are skipped for origins that are same-origin with `app.url`.

The checker does not report whether `allowSameSite` is enabled: it is a protected static property and cannot be read without reflection. The README covers it instead.

---

## 9. Frontend changes users must make

Tell users to search the frontend for `XSRF-TOKEN` (`grep -rn "XSRF-TOKEN"`) and change every match to the app's name. Keep the value in an env var on both sides (backend `XSRF_COOKIE`, frontend for example `VITE_XSRF_COOKIE` / `NEXT_PUBLIC_XSRF_COOKIE`).

- **axios** (every instance, not only `axios.defaults`): `withCredentials: true`, `withXSRFToken: true` (needed cross-origin; confirmed in axios 1.21.0), `xsrfCookieName: '<name>'`, `xsrfHeaderName: 'X-XSRF-TOKEN'`. The header name does not change.
- **fetch / ofetch / ky wrappers**: read the cookie by the new name, `decodeURIComponent` it, and send it as `X-XSRF-TOKEN` with `credentials: 'include'`.
- **Nuxt / Next Sanctum modules** that have their own cookie-name option, for example a `csrf.cookie` setting: set it (unverified).
- **Server-side proxies / BFFs / SSR** that forward cookies or read the token on the server: forward the renamed cookie.
- **Laravel Echo / broadcasting**:
  - If broadcast auth routes are in the `web` group, `Broadcast::routes()` excludes CSRF with `withoutMiddleware` (F8), so nothing changes.
  - If they run under `api` / `auth:sanctum` through the stateful pipeline, they **are** CSRF-checked, because route exclusions do not reach Sanctum's inner pipeline (F10). Echo then needs a custom `authorizer` that posts through the configured axios instance, or headers that carry `X-XSRF-TOKEN` from the renamed cookie.
- **Inertia**: set the name on the axios instance Inertia uses.
- **Unaffected**: forms using `@csrf` / `_token`, meta-tag `X-CSRF-TOKEN`, and Livewire (sends `_token`, unverified). The remember cookie is HttpOnly and needs no frontend change.

**Deploy order:**

1. Deploy the backend first, or both together.
2. If the frontend deploys first, it reads a cookie that does not exist yet, sends no header, and every write returns 419.
3. If only the backend is deployed, the old `XSRF-TOKEN` cookie keeps working until the session token regenerates: next login or remember sign-in (F16), or expiry. Then writes return 419.

Expect partial, delayed breakage, not an immediate failure.

---

## 10. Tests (Pest + Orchestra Testbench)

**`tests/TestCase.php`** extends `Orchestra\Testbench\TestCase`:

- `getPackageProviders()` returns `[SanctumServiceProvider::class, SiblingCookiesServiceProvider::class]`.
- `defineEnvironment($app)` sets:
  - `app.key` (fixed base64 32-byte key)
  - `app.name = 'My App'`
  - `app.url = 'https://api.domain.test'`
  - `session.driver = 'array'`
  - `session.domain = '.domain.test'`
  - `session.secure = true`
  - `sibling_cookies.xsrf_cookie = 'myapp-xsrf-token'`
  - `sibling_cookies.remember_cookie = 'myapp_remember'`
  - `sanctum.stateful = ['spa.domain.test']`
  - `sanctum.guard = ['web']`
  - `database.default = 'testing'` (sqlite memory)
- `defineDatabaseMigrations()` creates the users table (Testbench's `loadLaravelMigrations()`).
- `defineRoutes($router)` registers:
  - `web` group: `GET /web`, `POST /web`
  - `POST /remember-login`: `Auth::login(user, true)`
  - `GET /whoami` with `auth`: returns id and `Auth::viaRemember()`
  - `POST /logout`
  - `POST /logout-others`
  - Sanctum-stateful: `POST /api/ping` with `[EnsureFrontendRequestsAreStateful::class, 'auth:sanctum']`, and `GET /api/me` the same.
  - Defining Sanctum middleware explicitly on routes avoids depending on Testbench's `api` group.

**`tests/Pest.php`**: `uses(TestCase::class)->in(__DIR__);`

**CSRF is skipped in unit tests** (F4): `runningUnitTests()` is true when `$app['env'] === 'testing'`. Cookie-name tests do not need the check, because the cookie is added on every passing path. Tests that must see a 419 or a real token match switch the environment first with `$this->app['env'] = 'local';` (`Application::runningUnitTests()` reads `$this['env'] === 'testing'`). They establish the session token with `withSession(['_token' => 'known-token'])` and send `X-XSRF-TOKEN: encrypt(CookieValuePrefix::create('<cookie name>', key).'known-token', false)`, or replay the encrypted cookie from a previous response (`getCookie($name, decrypt: false)->getValue()`). Static CSRF state is reset by Testbench (F26).

### XsrfCookieTest

1. `GET /web` sets `myapp-xsrf-token` and no `XSRF-TOKEN`. Domain, path, secure, SameSite and `httpOnly=false` match the session config.
2. `GET /sanctum/csrf-cookie` sets `myapp-xsrf-token` and no `XSRF-TOKEN`.
3. With `sibling_cookies.xsrf_cookie` left at its package default (unset in the test), the cookie is `XSRF-TOKEN`. Installing the package alone does not rename the XSRF cookie.
4. Env `local`: `POST /web` without a token returns 419. With `X-XSRF-TOKEN` built from the session token it returns 200.
5. Env `local`, `Sec-Fetch-Site: same-site`, `PreventRequestForgery::allowSameSite()` returns 200 without a token. This proves the shared static state (F5).
6. Env `local`, `PreventRequestForgery::except(['web'])` gives `POST /web` 200 without a token.
7. A route with `->withoutMiddleware(PreventRequestForgery::class)` gives 200 in env `local` without a token (F8).
8. Sanctum stateful pipeline, env `local`, `Origin: https://spa.domain.test`:
   - `POST /api/ping` without a token returns 419.
   - With a valid header and an authenticated session it returns 200.
   - The response sets `myapp-xsrf-token` and not `XSRF-TOKEN`.
9. Non-stateful origin (`https://other.test`): `POST /api/ping` sets no XSRF cookie (pipeline inactive) and returns 401.
10. `sanctum.middleware.validate_csrf_token = ValidateCsrfToken::class` (the shipped default) and `= VerifyCsrfToken::class` both issue the renamed cookie.

### RememberCookieTest

11. `POST /remember-login` sets `myapp_remember_web` and neither `remember_web_`.sha1(SessionGuard::class) nor `remember_web_`.sha1(SiblingSessionGuard::class).
12. After login, the session contains key `login_web_`.sha1(SessionGuard::class). Pre-upgrade sessions therefore stay valid.
13. Fresh session: `GET /whoami` with only the remember cookie (from step 11) returns 200, the user id, and `viaRemember === true`.
14. Fresh session through Sanctum: `GET /api/me` with the remember cookie and stateful `Origin` returns 200 (F19).
15. After login, a second request through Sanctum `AuthenticateSession` with the session cookie stays authenticated. This pins `hashKey` parity (F17).
16. `POST /logout` with the remember cookie returns a `myapp_remember_web` cookie with a past expiry.
17. `POST /logout-others` (with password) while the remember cookie is present requeues `myapp_remember_web`.
18. `auth.guards.web.remember = 60` gives a remember cookie that expires in about 60 minutes. This pins factory parity for `remember`.
19. `Auth::guard('web')` is `instanceof SessionGuard` and `instanceof SiblingSessionGuard`.

### CheckCommandTest

For each check ID in the table, test at least the PASS case and every WARN/FAIL case by setting config, then:

```php
$this->artisan('sibling-cookies:check', ['--origin' => [...]])->expectsOutputToContain('<id>')->assertExitCode(0|1)
```

Required cases:

- `domain.app` FAIL
- `domain.frontend` FAIL with an empty domain and a different SPA host
- `domain.single-label` WARN
- `xsrf.wiring` FAIL with `sanctum.middleware.validate_csrf_token` set to a test-only subclass of `PreventRequestForgery`
- `names.xsrf-default` WARN on a shared domain, WARN on localhost with no domain, PASS on a non-local host with no domain
- `names.app-name` WARN
- `names.unique` FAIL (XSRF name equal to the session cookie name)
- `names.guards` FAIL (a guard with a custom driver returning a plain `SessionGuard` and `driver => 'session'` overridden for that test)
- `flags.secure`: all three outcomes
- `flags.same-site`: lax PASS, strict WARN, none without secure FAIL
- `sanctum.stateful` FAIL
- `sanctum.origin`:
  - PASS for `https://spa.domain.test`
  - FAIL for `http://localhost:3000` with entry `localhost` (port hint)
  - PASS with `localhost:3000`
  - PASS with `*.domain.test`
- `sanctum.entries` WARN for each of `https://x`, `.domain.test`, `*.domain.test`
- `cors.credentials` FAIL
- `cors.origin` FAIL
- `cors.any-origin` WARN
- `cors.headers` FAIL
- `cors.csrf-path` FAIL
- `cors.api-paths` WARN
- `origins.none` WARN
- Overall exit codes: all-pass gives 0, warnings only give 0, any fail gives 1
- The final line names this app's cookies and says other apps are not visible

---

## 11. CI: `.github/workflows/tests.yml`

- Triggers: `push`, `pull_request`.
- Matrix: `php: [8.3, 8.4, 8.5]`, `stability: [prefer-lowest, prefer-stable]`.
- Steps:
  1. `actions/checkout`
  2. `shivammathur/setup-php` with `extensions: pdo_sqlite, sqlite3` and `coverage: none`
  3. `composer update --${{ matrix.stability }} ${{ matrix.stability == 'prefer-lowest' && '--no-blocking' || '' }} --prefer-dist --no-interaction`
  4. `composer audit`, only when `matrix.stability == 'prefer-stable'`. Releases below Laravel 13.40.0 have published security advisories (Packagist, checked 2026-11-28), so auditing a 13.0.0 install would fail.
  5. `vendor/bin/pest`
- Without `--no-blocking`, a Composer 2.11.3 `prefer-lowest` dry run picked Laravel 13.40.0, so the `^13.0` floor would never be tested. With the flag it picked Laravel 13.0.0, Sanctum 4.3.1, Testbench 11.0.0 and Pest 4.4.0. Composer 2.8.12 picked 13.0.0 without the flag. In M0, confirm that the CI Composer version accepts the flag and that the job installs 13.0.0 (which version `setup-php` installs is unverified).
- No Pint, no formatting step.
- Optional: a scheduled weekly run, to catch drift in `createSessionDriver()` (R1).

---

## 12. README outline

1. **The problem.** Two to three sentences, plus a table of colliding cookie names and the symptom each causes. Main example, the setup that prompted the package: App 1 with its frontend at `https://app1.example.test` and API at `https://app1-api.example.test`, App 2 at `https://app2.example.test` and `https://app2-api.example.test`, both APIs with `SESSION_DOMAIN=.example.test`. Show the fix as `XSRF_COOKIE=app1_xsrf` and `XSRF_COOKIE=app2_xsrf`, matched in each frontend. Say that a sibling-host 419 clears after a GET through that API, while the nested-domain case persists until cookies are cleared. To spot the latter, open DevTools → Application → Cookies and look for two `XSRF-TOKEN` rows with different Domain values.
2. **Do you need this?** Open by saying that same-host HTTPS apps do not get the 419. Then the who-needs and who-does-not lists from section 1, including the `preventRequestForgery(allowSameSite: true)` alternative and its cost (it trusts every sibling subdomain; it needs HTTPS or localhost because of Sec-Fetch; it does nothing for remember-me).
3. **Requirements.** Laravel 13, Sanctum 4, PHP 8.3+.
4. **Install.** `composer require knvillena/laravel-sibling-cookies`. Optionally `php artisan vendor:publish --tag=sibling-cookies-config`.
5. **Configure.** Set `XSRF_COOKIE` (and optionally `REMEMBER_COOKIE`) in `.env` and `.env.example`. Make sure `APP_NAME` / `SESSION_COOKIE` are unique. Environments of one app on the same parent domain (for example staging and production) share `APP_NAME` by default, so each needs its own `XSRF_COOKIE`, `REMEMBER_COOKIE` and `SESSION_COOKIE`. Run `php artisan config:cache` if config is cached.
6. **Frontend.** Section 9, with axios and fetch snippets, the Echo note and the grep advice.
7. **What the package changes.**
   - The bindings for `PreventRequestForgery`, `ValidateCsrfToken` and `VerifyCsrfToken`.
   - The `session` guard driver override.
   - The session key is kept.
   - Nothing else is touched.
   - "If you use your own CSRF subclass, extend `SiblingPreventRequestForgery`."
   - Optional explicit wiring, for people who prefer it.
8. **Check your setup.** `php artisan sibling-cookies:check [--origin=...]`, sample output, the meaning of the exit codes, and a statement that it sees only this app.
9. **Upgrading / deploying.** Section 13.
10. **Local development.** Ports share cookies; plain-HTTP `.test` hosts get no Sec-Fetch shortcut; `SESSION_DOMAIN` must be empty, or a real parent, on localhost.
11. **Testing your app.** CSRF is skipped when `APP_ENV=testing`; how to exercise it.
12. **License.** MIT.

---

## 13. Upgrade and deploy notes (for users)

- **XSRF:**
  - Set the same name in both repos.
  - Deploy the backend first, then the frontend, or both together.
  - The old `XSRF-TOKEN` keeps working only until the session token regenerates.
  - The old cookie expires after `session.lifetime`; no cleanup is needed.
- **Remember-me:**
  - Logged-in sessions are kept.
  - Users who rely only on remember-me must sign in once.
  - The old `remember_web_<sha1>` cookie is ignored and left to expire (up to 400 days). It is not deleted, because it may belong to a sibling app.
- **Session cookie:** the package does not rename it. If two apps share `laravel-session`, changing `SESSION_COOKIE` signs everyone in that app out once.
- **Config caching:** run `php artisan config:cache` after changing env values.

---

## 14. Repository, release and Packagist

### M0, before the first commit

1. Find the noreply address: `gh api user --jq .id`, which gives `<id>+knvillena@users.noreply.github.com`.
2. Run `git init -b main`, then `git config user.name "knvillena"` and `git config user.email "<id>+knvillena@users.noreply.github.com"`. Commit only after both are set, because the global Git email may be a personal address.
3. Ask the owner to enable the GitHub settings "Keep my email addresses private" and "Block command line pushes that expose my email".
4. **Commit messages carry no attribution or `Co-Authored-By` lines**, even if the implementing tool adds them by default.
5. After the first commit, confirm that `git log --all --format='%ae %ce' | sort -u` shows only the noreply address. Then create the **private** repository and push: `gh repo create knvillena/laravel-sibling-cookies --private --source=. --push --description "..."`. Add the topics laravel, sanctum, csrf and cookies with `gh repo edit knvillena/laravel-sibling-cookies --add-topic laravel,sanctum,csrf,cookies`.

### M5, only after the owner's go-ahead

6. Check the history: `git log --all --format=%B | grep -i co-authored` (expect no output) and `git log --all --format='%ae %ce' | sort -u` (expect only the noreply address).
7. With `CHANGELOG.md` holding the `1.0.0` entry and CI green on `main`, make the repository public: `gh repo edit knvillena/laravel-sibling-cookies --visibility public`. Newer `gh` releases may also require `--accept-visibility-change-consequences` (unverified; 2.47.0 does not list it).
8. Run `git tag v1.0.0 && git push --tags`, then `gh release create v1.0.0 --notes-file` with the changelog excerpt.
9. Submit `https://github.com/knvillena/laravel-sibling-cookies` on packagist.org (logged in with GitHub). Enable the GitHub integration so tags auto-update. Confirm that the Packagist page shows no email; the composer.json has none.
10. Versioning: SemVer. The config keys, the command name and the cookie-name format are public API.

---

## 15. Milestones

| # | Milestone | Files | Done when |
|---|---|---|---|
| M0 | Scaffold | `composer.json`, `LICENSE`, `.gitignore`, `.gitattributes`, `phpunit.xml`, `tests/Pest.php`, `tests/TestCase.php`, `.github/workflows/tests.yml`, empty provider and config, Git identity and private repository (section 14, steps 1–5) | `composer install && vendor/bin/pest` passes with a smoke test that the provider loads and `config('sibling_cookies.xsrf_cookie') === 'XSRF-TOKEN'` by default. Every commit carries only the noreply address. CI is green on all matrix jobs in the private repository. |
| M1 | XSRF cookie | `src/Http/Middleware/SiblingPreventRequestForgery.php`, provider `register()` bindings, `config/sibling_cookies.php`, `tests/XsrfCookieTest.php` | Tests 1–10 pass in CI. |
| M2 | Remember cookie | `src/Auth/SiblingSessionGuard.php`, provider `extend('session')`, `tests/RememberCookieTest.php` | Tests 11–19 pass. A side-by-side diff of the closure against `AuthManager::createSessionDriver()` in the newest 13.x shows no missing argument. |
| M3 | Checker | `src/Console/CheckCommand.php`, provider `boot()`, `tests/CheckCommandTest.php` | Every row of the check table has passing tests for each of its outcomes, and the exit-code tests pass. |
| M4 | Docs | `README.md`, `CHANGELOG.md` | The README follows section 12. A manual run in fresh Laravel 13 + Sanctum apps over HTTPS (via a local CA), each with its API on a sibling host, plus the nested-domain setup from section 2, shows: switching apps no longer causes a 419, the nested case no longer sticks, and remember-me on one app survives a remember-login on the other. A same-host setup is not a valid check, because it gets no 419 without the package. |
| M5 | Release (only after the owner's go-ahead) | public repository, tag, GitHub release, Packagist | `composer require knvillena/laravel-sibling-cookies` works in a fresh app. Packagist lists v1.0.0. `git log` shows only the noreply address and no attribution lines. |

---

## 16. Decisions and risks

Q1–Q9 were decided on 2026-11-28. R1–R7 are risks to keep in view.

| # | Item | Decision or response |
|---|---|---|
| Q1 | Default XSRF name: unchanged `XSRF-TOKEN` (the XSRF cookie stays as it was until configured) or derived from `APP_NAME` (works at once, but renaming the app silently breaks the frontend). | **Keep `XSRF-TOKEN`**, set `XSRF_COOKIE` explicitly in both repos, and let the checker warn. |
| Q2 | Override the built-in `session` driver automatically, or ship an opt-in driver name (`'driver' => 'sibling-session'` in `config/auth.php`). | **Automatic**, for the same reason as the CSRF binding: there is nothing to forget. The checker's `names.guards` catches conflicts. Revisit if users ask for an opt-out. |
| Q3 | Require Sanctum, or only suggest it (non-Sanctum Inertia/Blade apps on sibling subdomains have the same XSRF problem). | **Require it in v1.** Make it optional later, guarding the Sanctum checks with `class_exists`. |
| Q4 | Fallback read of the legacy `remember_web_<sha1>` cookie for a smooth upgrade. | **No.** It adds code that runs forever, to save one sign-in for some users. Document the cost instead. |
| Q5 | Package name. | **`knvillena/laravel-sibling-cookies`.** The private repository (M0) takes the GitHub name; the Packagist name stays unreserved until M5. |
| Q6 | PHP 8.3 in the test matrix (Pest 4) or test on 8.4+ only. | **Keep 8.3:** `^4.4\|^5.0` resolves there (dry run, section 6). |
| Q7 | Support Laravel 11/12 (`VerifyCsrfToken`/`ValidateCsrfToken` era). | **Not in v1.** Whether the binding approach carries over is unverified; `PreventRequestForgery` and the Sec-Fetch logic may not exist there. |
| Q8 | `--strict` (warnings fail) and `--json` for CI. | **Not in v1.** Add in v1.1 if asked. |
| Q9 | Scope, given section 2: the XSRF part helps sibling-host, nested-domain and plain-HTTP setups only, and `allowSameSite` already covers the sibling-host HTTPS case for those who accept its cost. The remember-me part helps shared-domain apps that use remember-me. | **Keep both** and say in the README whom each part helps. The owner's apps use the sibling-host setup over HTTPS. |
| R1 | Drift between the `extend('session')` closure and `AuthManager::createSessionDriver()`. For example, a new constructor argument would be silently dropped, and a missing `hashKey` signs everyone out. | Tests 15 and 18, a weekly CI run against the newest 13.x, and a code comment pointing at the method. |
| R2 | Another package binds `PreventRequestForgery` or extends `session` too. The last registration wins. | The checker reports it (`xsrf.wiring`, `names.guards`); the README explains. |
| R3 | An app's own CSRF subclass is not covered by the binding. | Checker FAIL plus README: extend `SiblingPreventRequestForgery`. |
| R4 | Invalid cookie names from env (spaces, `;`). | No package validation. Symfony's `Cookie` constructor throws at runtime, which is a clear error. |
| R5 | Users assume the checker proves there is no collision. | The fixed final output line says it sees only this app; the README repeats it. |
| R6 | Leading-`*` stateful entries match more than intended (F12). | The checker warns. The README suggests exact hosts with ports. CSRF and CORS still protect against the broader match, so it is a warning, not a failure. |
| R7 | Out of scope for v1, possible later: an XHR/origin guard middleware (off by default); any "account ready"/2FA middleware. | Do not build in v1. |

---

### Critical Files for Implementation

Package (new):

- `src/SiblingCookiesServiceProvider.php`
- `src/Http/Middleware/SiblingPreventRequestForgery.php`
- `src/Auth/SiblingSessionGuard.php`
- `src/Console/CheckCommand.php`

Framework source to re-read while implementing (in any Laravel 13 app):

- `vendor/laravel/framework/src/Illuminate/Foundation/Http/Middleware/PreventRequestForgery.php`
- `vendor/laravel/framework/src/Illuminate/Auth/SessionGuard.php` and `vendor/laravel/framework/src/Illuminate/Auth/AuthManager.php` (`createSessionDriver()`)
- `vendor/laravel/sanctum/src/Http/Middleware/EnsureFrontendRequestsAreStateful.php`
