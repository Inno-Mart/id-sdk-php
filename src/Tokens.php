<?php

namespace InnoId;

/** What Inno ID issued. Keep the refresh token server-side only; it rotates on every use. */
final class Tokens
{
    public function __construct(
        public readonly string $accessToken,
        public readonly ?string $refreshToken,
        public readonly ?string $idToken,
        public readonly int $expiresAt,
    ) {
    }

    public static function fromResponse(array $r): self
    {
        return new self($r['access_token'] ?? '', $r['refresh_token'] ?? null, $r['id_token'] ?? null, time() + (int) ($r['expires_in'] ?? 0));
    }
}
