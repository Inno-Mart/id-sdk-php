<?php

namespace InnoId;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use GuzzleHttp\Client as Http;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use Psr\SimpleCache\CacheInterface;

/**
 * Sign in with Inno ID: authorization code + PKCE, ES256 tokens,
 * back-channel logout, event webhooks and the event feed.
 */
class Client
{
    public const BACKCHANNEL_EVENT = 'http://schemas.openid.net/event/backchannel-logout';
    public const EVENT_PREFIX = 'https://id.innomart.uz/events/';

    private ClientInterface $http;
    private ?array $discovery = null;
    private ?array $keys = null;

    /** Clock skew allowed when checking tokens, seconds. */
    public int $leeway = 60;

    public function __construct(
        public readonly Config $config,
        ?ClientInterface $http = null,
        private readonly ?CacheInterface $cache = null,
    ) {
        $this->http = $http ?? new Http(['timeout' => 10, 'http_errors' => false]);
    }

    // ---- Sign-in flow ------------------------------------------------------

    /**
     * Where to send the browser. Keep the returned Pending in the session.
     *
     * @param array{organization?:string,prompt?:string,login_hint?:string,locale?:string,max_age?:int,return?:string} $options
     *        organization: company id or slug, shows its branding and picks it (org_hint);
     *        prompt: none, login, consent or select_account
     * @return array{0:string,1:Pending}
     */
    public function authorizationUrl(array $options = []): array
    {
        $pending = new Pending(self::random(), self::random(), self::random(48), $options['return'] ?? null);
        $query = [
            'response_type' => 'code',
            'client_id' => $this->config->clientId,
            'redirect_uri' => $this->config->redirectUri,
            'scope' => implode(' ', $this->config->scopeList()),
            'state' => $pending->state,
            'nonce' => $pending->nonce,
            'code_challenge' => self::b64(hash('sha256', $pending->verifier, true)),
            'code_challenge_method' => 'S256',
        ];
        $map = ['organization' => 'org_hint', 'prompt' => 'prompt', 'login_hint' => 'login_hint', 'locale' => 'ui_locales', 'max_age' => 'max_age'];
        foreach ($map as $key => $param) {
            if (isset($options[$key]) && $options[$key] !== '') {
                $query[$param] = (string) $options[$key];
            }
        }

        return [$this->endpoint('authorization_endpoint').'?'.http_build_query($query, '', '&', PHP_QUERY_RFC3986), $pending];
    }

    /**
     * Finish the sign-in on the redirect URI.
     *
     * @param array<string,mixed> $query the callback's query ($_GET or $request->query())
     * @return array{0:Tokens,1:Claims}
     */
    public function exchange(array $query, ?Pending $pending): array
    {
        if (! $pending || ! isset($query['state']) || ! hash_equals($pending->state, (string) $query['state'])) {
            throw new InnoIdException('innoid: state does not match; start the sign-in again');
        }
        if (isset($query['error'])) {
            $e = new InnoIdException('innoid: '.$query['error'].(isset($query['error_description']) ? ': '.$query['error_description'] : ''));
            $e->oauthError = (string) $query['error'];
            throw $e;
        }
        if (empty($query['code'])) {
            throw new InnoIdException('innoid: no code in the callback');
        }
        $tokens = Tokens::fromResponse($this->token([
            'grant_type' => 'authorization_code',
            'code' => (string) $query['code'],
            'redirect_uri' => $this->config->redirectUri,
            'code_verifier' => $pending->verifier,
        ]));
        if (! $tokens->idToken) {
            throw new InnoIdException('innoid: no id_token; is the openid scope asked?');
        }
        $claims = $this->verifyIdToken($tokens->idToken, $pending->nonce);

        return [$tokens, $claims];
    }

    /** New tokens for a refresh token. The old one stops working. */
    public function refresh(string $refreshToken): Tokens
    {
        return Tokens::fromResponse($this->token(['grant_type' => 'refresh_token', 'refresh_token' => $refreshToken]));
    }

    /** Check an ID token: ES256, issuer, audience, expiry and the nonce. */
    public function verifyIdToken(string $jwt, ?string $nonce = null): Claims
    {
        $raw = $this->decode($jwt);
        if ($nonce !== null && ! hash_equals($nonce, (string) ($raw['nonce'] ?? ''))) {
            throw new InnoIdException('innoid: id_token nonce does not match');
        }

        return new Claims($raw);
    }

    /** Fresh claims with the access token. */
    public function userinfo(string $accessToken): Claims
    {
        $r = $this->send('GET', $this->endpoint('userinfo_endpoint'), ['headers' => ['Authorization' => 'Bearer '.$accessToken]]);

        return new Claims($r);
    }

    /** Where to send the browser to sign out of Inno ID too. */
    public function logoutUrl(?string $idToken = null, ?string $state = null): string
    {
        $query = array_filter([
            'client_id' => $this->config->clientId,
            'id_token_hint' => $idToken,
            'post_logout_redirect_uri' => $this->config->postLogoutRedirectUri ?: null,
            'state' => $state,
        ]);

        return $this->endpoint('end_session_endpoint').'?'.http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    /** Revoke a refresh or access token (on the product's own sign-out). */
    public function revoke(string $token, string $hint = 'refresh_token'): void
    {
        $this->send('POST', $this->endpoint('revocation_endpoint'), ['form_params' => ['token' => $token, 'token_type_hint' => $hint]] + $this->auth(), true);
    }

    // ---- Back-channel logout and events -------------------------------------

    /**
     * Check a back-channel logout_token. End the session with sid, or every
     * session of sub when sid is null.
     *
     * @return array{sub:?string,sid:?string}
     */
    public function verifyLogoutToken(string $jwt): array
    {
        $raw = $this->decode($jwt);
        if (! isset(((array) ($raw['events'] ?? []))[self::BACKCHANNEL_EVENT]) || isset($raw['nonce']) || (empty($raw['sub']) && empty($raw['sid']))) {
            throw new InnoIdException('innoid: not a logout token');
        }

        return ['sub' => $raw['sub'] ?? null, 'sid' => $raw['sid'] ?? null];
    }

    /** Check an event_token from the events webhook. Events may repeat: skip seen ids. */
    public function verifyEventToken(string $jwt): Event
    {
        $raw = $this->decode($jwt);
        foreach ((array) ($raw['events'] ?? []) as $kind => $payload) {
            if (str_starts_with($kind, self::EVENT_PREFIX) && strlen($kind) > strlen(self::EVENT_PREFIX)) {
                return new Event((int) ($raw['event_id'] ?? 0), substr($kind, strlen(self::EVENT_PREFIX)), $raw['sub'] ?? null, (array) $payload);
            }
        }
        throw new InnoIdException('innoid: no event in the token');
    }

    /**
     * The event feed after an id (Inno-Mart products only, needs the secret).
     *
     * @return array{0:list<Event>,1:int} events and the id to ask after next
     */
    public function events(int $after = 0): array
    {
        $r = $this->send('GET', $this->config->issuer().'/events?after='.$after, $this->auth());
        $events = [];
        foreach ($r['events'] ?? [] as $e) {
            $payload = (array) ($e['payload'] ?? []);
            $events[] = new Event((int) $e['id'], (string) $e['type'], $payload['sub'] ?? null, $payload);
        }

        return [$events, (int) ($r['next'] ?? $after)];
    }

    /** A company's profile and branding by its org_id. */
    public function organization(string $id): array
    {
        return $this->send('GET', $this->config->issuer().'/organizations/'.rawurlencode($id), $this->auth());
    }

    // ---- Internals ----------------------------------------------------------

    /** @return array<string,mixed> */
    private function decode(string $jwt): array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw new InnoIdException('innoid: malformed token');
        }
        $header = json_decode(JWT::urlsafeB64Decode($parts[0]), true);
        if (($header['alg'] ?? '') !== 'ES256') {
            throw new InnoIdException('innoid: only ES256 tokens are accepted');
        }
        $old = JWT::$leeway;
        JWT::$leeway = $this->leeway;
        try {
            $keys = $this->keys();
            if (! isset($keys[$header['kid'] ?? ''])) {
                // The keys were rotated: read them again once.
                $keys = $this->keys(true);
            }
            $payload = JWT::decode($jwt, $keys);
        } catch (InnoIdException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new InnoIdException('innoid: '.$e->getMessage(), 0, $e);
        } finally {
            JWT::$leeway = $old;
        }
        $raw = json_decode(json_encode($payload), true);
        if (($raw['iss'] ?? '') !== $this->config->issuer()) {
            throw new InnoIdException('innoid: wrong issuer');
        }
        $aud = (array) ($raw['aud'] ?? []);
        if (! in_array($this->config->clientId, $aud, true)) {
            throw new InnoIdException('innoid: token is for another client');
        }

        return $raw;
    }

    /** @return array<string,\Firebase\JWT\Key> */
    private function keys(bool $fresh = false): array
    {
        if ($this->keys !== null && ! $fresh) {
            return $this->keys;
        }
        $cacheKey = 'innoid.jwks.'.md5($this->config->issuer());
        $set = (! $fresh && $this->cache) ? $this->cache->get($cacheKey) : null;
        if (! $set) {
            $set = $this->send('GET', $this->endpoint('jwks_uri'));
            $this->cache?->set($cacheKey, $set, 3600);
        }
        // Keep only keys we can use (the set may grow new kinds).
        $set['keys'] = array_values(array_filter($set['keys'] ?? [], fn ($k) => ($k['kty'] ?? '') === 'EC' && ($k['crv'] ?? '') === 'P-256'));

        return $this->keys = $set['keys'] ? JWK::parseKeySet($set, 'ES256') : [];
    }

    private function endpoint(string $name): string
    {
        if ($this->discovery === null) {
            $cacheKey = 'innoid.discovery.'.md5($this->config->issuer());
            $this->discovery = $this->cache?->get($cacheKey);
            if (! $this->discovery) {
                $this->discovery = $this->send('GET', $this->config->issuer().'/.well-known/openid-configuration');
                $this->cache?->set($cacheKey, $this->discovery, 3600);
            }
        }
        if (empty($this->discovery[$name])) {
            throw new InnoIdException("innoid: discovery has no {$name}");
        }

        return $this->discovery[$name];
    }

    private function token(array $form): array
    {
        return $this->send('POST', $this->endpoint('token_endpoint'), ['form_params' => $form + ($this->config->clientSecret === null ? ['client_id' => $this->config->clientId] : [])] + $this->auth());
    }

    private function auth(): array
    {
        if ($this->config->clientSecret === null) {
            return [];
        }

        return ['auth' => [rawurlencode($this->config->clientId), rawurlencode($this->config->clientSecret)]];
    }

    private function send(string $method, string $url, array $options = [], bool $empty = false): array
    {
        try {
            $res = $this->http->request($method, $url, $options + ['http_errors' => false, 'headers' => ['Accept' => 'application/json']]);
        } catch (GuzzleException $e) {
            throw new InnoIdException('innoid: '.$e->getMessage(), 0, $e);
        }
        $body = (string) $res->getBody();
        $data = $body === '' ? [] : json_decode($body, true);
        if ($res->getStatusCode() >= 400) {
            $e = new InnoIdException("innoid: {$method} {$url}: HTTP {$res->getStatusCode()}".(isset($data['error']) ? ' '.$data['error'] : ''));
            $e->oauthError = $data['error'] ?? null;
            throw $e;
        }
        if (! is_array($data)) {
            if ($empty) {
                return [];
            }
            throw new InnoIdException("innoid: {$method} {$url}: not JSON");
        }

        return $data;
    }

    private static function random(int $bytes = 24): string
    {
        return self::b64(random_bytes($bytes));
    }

    private static function b64(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }
}
