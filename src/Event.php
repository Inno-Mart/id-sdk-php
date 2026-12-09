<?php

namespace InnoId;

/** One change in Inno ID (webhook or feed). Use $id to skip repeats. */
final class Event
{
    public const SESSION_REVOKED = 'session.revoked';
    public const USER_UPDATED = 'user.updated';
    public const USER_DISABLED = 'user.disabled';
    public const USER_DELETED = 'user.deleted';
    public const MEMBERSHIP_CREATED = 'membership.created';
    public const MEMBERSHIP_UPDATED = 'membership.updated';
    public const MEMBERSHIP_DELETED = 'membership.deleted';
    public const ORGANIZATION_UPDATED = 'organization.updated';
    public const ORGANIZATION_DELETED = 'organization.deleted';
    public const APP_REVOKED = 'app.revoked';

    /** @param array<string,mixed> $payload */
    public function __construct(
        public readonly int $id,
        public readonly string $type,
        public readonly ?string $subject,
        public readonly array $payload,
    ) {
    }
}
