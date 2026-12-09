<?php

namespace InnoId\Laravel\Events;

use Illuminate\Contracts\Auth\Authenticatable;
use InnoId\Claims;
use InnoId\Tokens;

/**
 * Someone signed in with Inno ID. A listener finds or creates the local user
 * by $claims->subject and sets $user; the package then logs them in.
 */
class SignedIn
{
    public ?Authenticatable $user = null;

    /** Set to false to keep the person on the guard you log in yourself. */
    public bool $remember = false;

    public function __construct(public readonly Claims $claims, public readonly Tokens $tokens)
    {
    }
}
