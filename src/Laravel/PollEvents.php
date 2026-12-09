<?php

namespace InnoId\Laravel;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\Cache;
use InnoId\Client;
use InnoId\Laravel\Events\EventReceived;

/** Reads the Inno ID event feed and fires EventReceived. Schedule it every minute. */
class PollEvents extends Command
{
    protected $signature = 'innoid:events {--from= : start after this event id}';

    protected $description = 'Read new events from Inno ID';

    public function handle(Client $innoid): int
    {
        $after = (int) ($this->option('from') ?? Cache::get('innoid.events.after', 0));
        do {
            [$events, $next] = $innoid->events($after);
            foreach ($events as $e) {
                event(new EventReceived($e));
            }
            $after = $next;
            Cache::forever('innoid.events.after', $after);
        } while (count($events) > 0);
        $this->info("innoid: up to event {$after}");

        return self::SUCCESS;
    }
}
