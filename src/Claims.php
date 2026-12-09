<?php

namespace InnoId;

/** What Inno ID says about the person (ID token or userinfo). */
final class Claims
{
    public readonly string $subject;
    public readonly ?string $sessionId;
    public readonly ?string $name;
    public readonly ?string $picture;
    public readonly ?string $email;
    public readonly bool $emailVerified;
    public readonly ?string $phone;
    public readonly bool $phoneVerified;
    public readonly ?string $locale;
    public readonly ?string $zoneinfo;
    /** @var list<string> sms, pwd, otp, hwk, mfa, imp… */
    public readonly array $amr;
    /** The company, for products that ask for one. */
    public readonly ?string $orgId;
    public readonly ?string $orgName;
    /** @var list<string> owner, admin or member */
    public readonly array $roles;
    /** @var array{id:int,name:string,permissions:list<string>}|null the company's own role */
    public readonly ?array $orgRole;
    /** Inno ID admin acting as the person (RFC 8693), or null. */
    public readonly ?string $actor;

    /** @param array<string,mixed> $raw */
    public function __construct(public readonly array $raw)
    {
        $this->subject = (string) ($raw['sub'] ?? '');
        $this->sessionId = $raw['sid'] ?? null;
        $this->name = $raw['name'] ?? null;
        $this->picture = $raw['picture'] ?? null;
        $this->email = $raw['email'] ?? null;
        $this->emailVerified = (bool) ($raw['email_verified'] ?? false);
        $this->phone = $raw['phone_number'] ?? null;
        $this->phoneVerified = (bool) ($raw['phone_number_verified'] ?? false);
        $this->locale = $raw['locale'] ?? null;
        $this->zoneinfo = $raw['zoneinfo'] ?? null;
        $this->amr = array_values((array) ($raw['amr'] ?? []));
        $this->orgId = $raw['org_id'] ?? null;
        $this->orgName = $raw['org_name'] ?? null;
        $this->roles = array_values((array) ($raw['roles'] ?? []));
        $this->orgRole = isset($raw['org_role']) ? (array) $raw['org_role'] : null;
        $this->actor = isset($raw['act']) ? (string) (((array) $raw['act'])['sub'] ?? '') : null;
    }

    public function hasRole(string $role): bool
    {
        return in_array($role, $this->roles, true);
    }

    /** Owners and admins can do everything; others by their company role. */
    public function can(string $permission): bool
    {
        if ($this->hasRole('owner') || $this->hasRole('admin')) {
            return true;
        }

        return in_array($permission, (array) ($this->orgRole['permissions'] ?? []), true);
    }

    public function impersonated(): bool
    {
        return $this->actor !== null;
    }
}
