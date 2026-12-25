<?php

use Illuminate\Support\Str;

return [
    // Name of the cookie that carries the CSRF token to the SPA. Must match the
    // frontend's xsrfCookieName. Give every app on the shared domain its own value.
    'xsrf_cookie' => env('XSRF_COOKIE', 'XSRF-TOKEN'),

    // Prefix of the remember-me cookie; the guard name is appended ("_web").
    'remember_cookie' => trim((string) env('REMEMBER_COOKIE', ''))
        ?: (Str::slug((string) env('APP_NAME', 'laravel'), '_') ?: 'laravel').'_remember',
];
