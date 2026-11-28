# Changelog

All notable changes to `knvillena/laravel-sibling-cookies` will be documented in this file.

## 1.0.0 - Unreleased

- Add `SiblingPreventRequestForgery` middleware to issue the XSRF cookie under `config('sibling_cookies.xsrf_cookie')`, bound automatically for `PreventRequestForgery`, `ValidateCsrfToken` and `VerifyCsrfToken`.
- Add `SiblingSessionGuard` extending `SessionGuard` to issue remember-me cookies under `config('sibling_cookies.remember_cookie').'_'.$guard` while preserving `SessionGuard`'s session key.
- Add `php artisan sibling-cookies:check` command to verify cookie domain, CSRF wiring, cookie names, flags, Sanctum stateful domains and CORS configuration.
