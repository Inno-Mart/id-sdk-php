<?php

namespace InnoId\Laravel\Events;

/**
 * Inno ID ended a session (back-channel logout). End the local session
 * with $sessionId, or every session of $subject when $sessionId is null.
 * The package stores sid in the session as innoid.sid to make this easy.
 */
class SignedOut
{
    public function __construct(public readonly ?string $subject, public readonly ?string $sessionId)
    {
    }
}
