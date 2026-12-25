# Changelog

All notable changes to `knvillena/laravel-sibling-cookies` will be documented in this file.

## 1.0.3 - 2026-12-26

- Fall back cleanly when `REMEMBER_COOKIE` is blank or `APP_NAME` slugs to an empty string (such as non-ASCII or punctuation-only names), and warn on `names.app-name` in `sibling-cookies:check` when the fallback prefix is active.
- Normalize host and domain comparisons case-insensitively in `sibling-cookies:check`.
- Strip any `APP_URL` subpath when checking CORS coverage for `/sanctum/csrf-cookie` and API routes.
- Guard `getMiddlewareGroups()` in `sibling-cookies:check` against custom `Illuminate\Contracts\Http\Kernel` bindings that do not extend `Illuminate\Foundation\Http\Kernel`.

## 1.0.2 - 2026-12-26

- Fix `SiblingPreventRequestForgery` stripping the auto-HTTPS `Secure` flag from the renamed XSRF cookie when `session.secure` is `null` (Laravel's default).
- Tighten `laravel/sanctum` constraint to `^4.3.1` to match Laravel 13 compatibility and exclude `.gitattributes`/`.gitignore` from dist archives.
- Update CI workflow to `actions/checkout@v7` (resolving Node.js 20 deprecation warnings) and add PHP 8.6 to the test matrix.

## 1.0.1 - 2026-11-28

- Fix `sibling-cookies:check` passing `names.app-name` on default Laravel 13 installs: it now detects `laravel_session` as well as `laravel-session`.
- Fix the `sanctum.entries` warning for entries starting with `.`, which recommended `*.domain.com` while the next check warned about it.
- Fall back to `XSRF-TOKEN` when `XSRF_COOKIE` is blank instead of throwing on every web response.

## 1.0.0 - 2026-11-28

- Add `SiblingPreventRequestForgery` middleware to issue the XSRF cookie under `config('sibling_cookies.xsrf_cookie')`, bound automatically for `PreventRequestForgery`, `ValidateCsrfToken` and `VerifyCsrfToken`.
- Add `SiblingSessionGuard` extending `SessionGuard` to issue remember-me cookies under `config('sibling_cookies.remember_cookie').'_'.$guard` while preserving `SessionGuard`'s session key.
- Add `php artisan sibling-cookies:check` command to verify cookie domain, CSRF wiring, cookie names, flags, Sanctum stateful domains and CORS configuration.
