# Inno ID для PHP и Laravel

Вход через Inno ID (OpenID Connect): код авторизации + PKCE, токены ES256,
back-channel logout, вебхуки событий и лента событий. PHP 8.2+.

```sh
composer require innomart/inno-id
```

Пока пакета нет в Packagist, подключите репозиторий в `composer.json`:

```json
"repositories": [{ "type": "vcs", "url": "https://github.com/Inno-Mart/id-sdk-php" }]
```

## Laravel

Провайдер подключается сам. В `.env`:

```dotenv
INNOID_ISSUER=https://id.innomart.uz
INNOID_CLIENT_ID=crm
INNOID_CLIENT_SECRET=...
INNOID_REDIRECT_URI=https://crm.innomart.uz/auth/innoid/callback
INNOID_POST_LOGOUT_REDIRECT_URI=https://crm.innomart.uz/
# true только для продуктов, которые работают внутри компании (CRM)
INNOID_ORGANIZATION=true
```

Маршруты (префикс `auth/innoid`, меняется в `config/innoid.php`,
`php artisan vendor:publish --tag=innoid-config`):

| Маршрут | Что делает |
|---|---|
| `GET login` (`innoid.login`) | редирект в Inno ID; `?org=<slug>` — брендированный вход компании |
| `GET callback` | завершает вход, событие `SignedIn` |
| `POST logout` | отзывает токен и выводит из Inno ID |
| `POST backchannel` | back-channel logout URI клиента, событие `SignedOut` |
| `POST events` | вебхук событий, событие `EventReceived` |

Исключите `auth/innoid/backchannel` и `auth/innoid/events` из CSRF (`validateCsrfTokens(except: [...])`).

Найдите или создайте пользователя в слушателе:

```php
use InnoId\Laravel\Events\SignedIn;

Event::listen(function (SignedIn $e) {
    $e->user = User::updateOrCreate(
        ['innoid_sub' => $e->claims->subject],
        ['name' => $e->claims->name, 'email' => $e->claims->email, 'phone' => $e->claims->phone],
    );
    // $e->claims->orgId, ->roles, ->can('members'), ->impersonated()
});
```

После входа в сессии лежит `innoid` (`sub`, `sid`, `org_id`, токены).
`SignedOut` приносит `subject` и `sessionId`: завершите сессии с этим `sid` (или все сессии человека).

Лента событий вместо вебхука: `php artisan innoid:events` в планировщике раз в минуту.

## Без Laravel

```php
$innoid = new InnoId\Client(new InnoId\Config(
    clientId: 'crm', clientSecret: getenv('INNOID_CLIENT_SECRET'),
    redirectUri: 'https://crm.innomart.uz/auth/innoid/callback',
    organization: true,
));

[$url, $pending] = $innoid->authorizationUrl(['organization' => 'oila-market']);
$_SESSION['innoid'] = $pending->toArray();
header('Location: '.$url);

// callback
[$tokens, $claims] = $innoid->exchange($_GET, InnoId\Pending::fromArray($_SESSION['innoid'] ?? null));
```

Ещё: `refresh()`, `userinfo()`, `logoutUrl()`, `revoke()`, `verifyLogoutToken()`,
`verifyEventToken()`, `events($after)`, `organization($id)`. Ошибки — `InnoId\InnoIdException`
(`oauthError` содержит код OAuth, например `login_required`).

```sh
composer install && vendor/bin/phpunit
```
