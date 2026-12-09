<?php

namespace InnoId\Laravel\Events;

use InnoId\Event;

/** A change in Inno ID from the webhook or the feed (innoid:events). Skip repeated $event->id. */
class EventReceived
{
    public function __construct(public readonly Event $event)
    {
    }
}
