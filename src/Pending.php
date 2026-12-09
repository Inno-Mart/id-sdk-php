<?php

namespace InnoId;

/**
 * What the product keeps between the redirect to Inno ID and the callback
 * (in the session). The verifier is a secret.
 */
final class Pending
{
    public function __construct(
        public readonly string $state,
        public readonly string $nonce,
        public readonly string $verifier,
        public readonly ?string $return = null,
    ) {
    }

    public function toArray(): array
    {
        return ['state' => $this->state, 'nonce' => $this->nonce, 'verifier' => $this->verifier, 'return' => $this->return];
    }

    public static function fromArray(?array $data): ?self
    {
        if (! $data || empty($data['state']) || empty($data['verifier'])) {
            return null;
        }

        return new self($data['state'], $data['nonce'] ?? '', $data['verifier'], $data['return'] ?? null);
    }
}
