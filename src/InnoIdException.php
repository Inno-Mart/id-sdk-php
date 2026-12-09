<?php

namespace InnoId;

/** Anything that went wrong talking to Inno ID or checking its tokens. */
class InnoIdException extends \RuntimeException
{
    /** The OAuth error from the callback, e.g. login_required or access_denied. */
    public ?string $oauthError = null;
}
