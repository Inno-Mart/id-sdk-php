<?php

namespace InnoId\Tests;

use Firebase\JWT\JWT;
use GuzzleHttp\Client as Http;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use InnoId\Client;
use InnoId\Config;
use InnoId\Event;
use InnoId\InnoIdException;
use PHPUnit\Framework\TestCase;

final class ClientTest extends TestCase
{
    private const ISS = 'https://id.test';

    private \OpenSSLAsymmetricKey $key;
    private array $jwk;
    private MockHandler $mock;
    private array $sent = [];

    protected function setUp(): void
    {
        $this->key = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
        $ec = openssl_pkey_get_details($this->key)['ec'];
        $b64 = fn ($s) => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
        $this->jwk = ['kty' => 'EC', 'crv' => 'P-256', 'kid' => 'k1', 'use' => 'sig', 'alg' => 'ES256', 'x' => $b64($ec['x']), 'y' => $b64($ec['y'])];
    }

    private function client(array $responses, ?string $secret = 'secret'): Client
    {
        $discovery = new Response(200, [], json_encode([
            'issuer' => self::ISS,
            'authorization_endpoint' => self::ISS.'/authorize',
            'token_endpoint' => self::ISS.'/oauth/token',
            'userinfo_endpoint' => self::ISS.'/userinfo',
            'jwks_uri' => self::ISS.'/keys',
            'end_session_endpoint' => self::ISS.'/end_session',
            'revocation_endpoint' => self::ISS.'/revoke',
        ]));
        $this->mock = new MockHandler(array_merge([$discovery], $responses));
        $stack = HandlerStack::create($this->mock);
        $stack->push(Middleware::history($this->sent));

        return new Client(new Config('crm', $secret, 'https://crm.test/cb', self::ISS, organization: true, postLogoutRedirectUri: 'https://crm.test/'), new Http(['handler' => $stack]));
    }

    private function keys(): Response
    {
        // An unknown key kind must not break the set.
        return new Response(200, [], json_encode(['keys' => [['kty' => 'EC', 'crv' => 'secp256k1', 'kid' => 'odd', 'x' => 'AA', 'y' => 'AA'], $this->jwk]]));
    }

    private function sign(array $claims, string $kid = 'k1'): string
    {
        return JWT::encode($claims + ['iss' => self::ISS, 'aud' => 'crm', 'iat' => time(), 'exp' => time() + 300], $this->key, 'ES256', $kid);
    }

    public function testAuthorizationUrlHasPkceAndOrganization(): void
    {
        $c = $this->client([]);
        [$url, $pending] = $c->authorizationUrl(['organization' => 'oila', 'prompt' => 'select_account']);
        parse_str(parse_url($url, PHP_URL_QUERY), $q);
        $this->assertStringStartsWith(self::ISS.'/authorize?', $url);
        $this->assertSame('S256', $q['code_challenge_method']);
        $this->assertSame(rtrim(strtr(base64_encode(hash('sha256', $pending->verifier, true)), '+/', '-_'), '='), $q['code_challenge']);
        $this->assertSame('oila', $q['org_hint']);
        $this->assertStringContainsString('orgs', $q['scope']);
        $this->assertSame($pending->state, $q['state']);
    }

    public function testExchangeVerifiesTheIdToken(): void
    {
        $c = $this->client([]);
        [, $pending] = $c->authorizationUrl();
        $id = $this->sign(['sub' => 'u1', 'sid' => 's1', 'nonce' => $pending->nonce, 'org_id' => 'o1', 'roles' => ['member'], 'org_role' => ['id' => 3, 'name' => 'Sotuv', 'permissions' => ['members']], 'act' => ['sub' => 'admin1']]);
        $this->mock->append(new Response(200, [], json_encode(['access_token' => 'at', 'refresh_token' => 'rt', 'id_token' => $id, 'expires_in' => 300])), $this->keys());

        [$tokens, $claims] = $c->exchange(['code' => 'c1', 'state' => $pending->state], $pending);
        $this->assertSame('rt', $tokens->refreshToken);
        $this->assertSame('u1', $claims->subject);
        $this->assertSame('o1', $claims->orgId);
        $this->assertTrue($claims->can('members'));
        $this->assertFalse($claims->can('company'));
        $this->assertTrue($claims->impersonated());

        $req = $this->sent[1]['request'];
        parse_str((string) $req->getBody(), $form);
        $this->assertSame($pending->verifier, $form['code_verifier']);
        $this->assertSame('Basic '.base64_encode('crm:secret'), $req->getHeaderLine('Authorization'));
    }

    public function testExchangeRefusesWrongStateAndNonce(): void
    {
        $c = $this->client([]);
        [, $pending] = $c->authorizationUrl();
        try {
            $c->exchange(['code' => 'c', 'state' => 'other'], $pending);
            $this->fail('state');
        } catch (InnoIdException) {
        }
        $this->mock->append(new Response(200, [], json_encode(['access_token' => 'at', 'id_token' => $this->sign(['sub' => 'u1', 'nonce' => 'bad'])])), $this->keys());
        $this->expectException(InnoIdException::class);
        $c->exchange(['code' => 'c', 'state' => $pending->state], $pending);
    }

    public function testCallbackErrorKeepsTheOAuthCode(): void
    {
        $c = $this->client([]);
        [, $pending] = $c->authorizationUrl();
        try {
            $c->exchange(['error' => 'login_required', 'state' => $pending->state], $pending);
            $this->fail('error');
        } catch (InnoIdException $e) {
            $this->assertSame('login_required', $e->oauthError);
        }
    }

    public function testTokensForOtherClientsOrIssuersAreRefused(): void
    {
        $c = $this->client([$this->keys()]);
        try {
            $c->verifyIdToken($this->sign(['sub' => 'u', 'aud' => 'lync']));
            $this->fail('aud');
        } catch (InnoIdException) {
        }
        $this->expectException(InnoIdException::class);
        $c->verifyIdToken($this->sign(['sub' => 'u', 'iss' => 'https://evil.test']));
    }

    public function testRotatedKeysAreReadAgain(): void
    {
        $c = $this->client([new Response(200, [], json_encode(['keys' => []])), $this->keys()]);
        $this->assertSame('u', $c->verifyIdToken($this->sign(['sub' => 'u']))->subject);
    }

    public function testLogoutToken(): void
    {
        $c = $this->client([$this->keys()]);
        $t = $c->verifyLogoutToken($this->sign(['sub' => 'u1', 'sid' => 's1', 'jti' => 'j', 'events' => [Client::BACKCHANNEL_EVENT => new \stdClass()]]));
        $this->assertSame(['sub' => 'u1', 'sid' => 's1'], $t);

        $this->expectException(InnoIdException::class);
        $c->verifyLogoutToken($this->sign(['sub' => 'u1', 'nonce' => 'n', 'events' => [Client::BACKCHANNEL_EVENT => new \stdClass()]]));
    }

    public function testEventToken(): void
    {
        $c = $this->client([$this->keys()]);
        $e = $c->verifyEventToken($this->sign(['sub' => 'u1', 'event_id' => 42, 'events' => [Client::EVENT_PREFIX.'user.updated' => ['sub' => 'u1', 'name' => 'Ali']]]));
        $this->assertSame(42, $e->id);
        $this->assertSame(Event::USER_UPDATED, $e->type);
        $this->assertSame('Ali', $e->payload['name']);
    }

    public function testFeed(): void
    {
        $c = $this->client([]);
        $this->mock->reset();
        $this->mock->append(new Response(200, [], json_encode(['events' => [['id' => 7, 'type' => 'session.revoked', 'payload' => ['sid' => 's', 'sub' => 'u']]], 'next' => 7])));
        [$events, $next] = $c->events(5);
        $this->assertSame(7, $next);
        $this->assertSame('u', $events[0]->subject);
        $this->assertStringEndsWith('/events?after=5', (string) $this->sent[0]['request']->getUri());
    }

    public function testLogoutUrl(): void
    {
        $url = $this->client([])->logoutUrl('idt');
        parse_str(parse_url($url, PHP_URL_QUERY), $q);
        $this->assertSame('https://crm.test/', $q['post_logout_redirect_uri']);
        $this->assertSame('idt', $q['id_token_hint']);
    }

    public function testPublicClientSendsClientId(): void
    {
        $c = $this->client([], null);
        $c->authorizationUrl();
        $this->mock->append(new Response(200, [], json_encode(['access_token' => 'a', 'refresh_token' => 'r2', 'expires_in' => 60])));
        $this->assertSame('r2', $c->refresh('r1')->refreshToken);
        parse_str((string) $this->sent[1]['request']->getBody(), $form);
        $this->assertSame('crm', $form['client_id']);
        $this->assertFalse($this->sent[1]['request']->hasHeader('Authorization'));
    }
}
