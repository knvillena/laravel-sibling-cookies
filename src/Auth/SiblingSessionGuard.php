<?php

namespace Knvillena\SiblingCookies\Auth;

use Illuminate\Auth\SessionGuard;

class SiblingSessionGuard extends SessionGuard
{
    // Keep SessionGuard's session key so upgrading does not sign active users out.
    public function getName(): string
    {
        return 'login_'.$this->name.'_'.sha1(SessionGuard::class);
    }

    public function getRecallerName(): string
    {
        return (trim((string) config('sibling_cookies.remember_cookie', '')) ?: 'laravel_remember').'_'.$this->name;
    }
}
