<?php

namespace InnoId\Laravel;

use Illuminate\Support\ServiceProvider;
use InnoId\Client;
use InnoId\Config;

class InnoIdServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../../config/innoid.php', 'innoid');
        $this->app->singleton(Client::class, function ($app) {
            $c = $app['config']['innoid'];

            return new Client(new Config(
                clientId: (string) $c['client_id'],
                clientSecret: $c['client_secret'] ?: null,
                redirectUri: (string) $c['redirect_uri'],
                issuer: (string) $c['issuer'],
                scopes: $c['scopes'],
                organization: (bool) $c['organization'],
                postLogoutRedirectUri: (string) ($c['post_logout_redirect_uri'] ?? ''),
            ), cache: $app['cache.store']);
        });
    }

    public function boot(): void
    {
        $this->publishes([__DIR__.'/../../config/innoid.php' => config_path('innoid.php')], 'innoid-config');
        if (config('innoid.routes', true)) {
            $this->loadRoutesFrom(__DIR__.'/../../routes/innoid.php');
        }
        if ($this->app->runningInConsole()) {
            $this->commands([PollEvents::class]);
        }
    }
}
