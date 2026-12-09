<?php

namespace InnoId;

/** The product as registered in Inno ID. */
final class Config
{
    public const DEFAULT_ISSUER = 'https://id.innomart.uz';

    /**
     * @param string        $clientId     from the admin (products) or the developer cabinet (external apps)
     * @param string|null   $clientSecret null for public clients (SPA, mobile)
     * @param string        $redirectUri  one of the client's redirect URIs
     * @param list<string>  $scopes       openid, profile, email, phone, offline_access by default
     * @param bool          $organization ask which company the person works in (scope orgs),
     *                                    for products that only work inside a company, like Inno-CRM
     */
    public function __construct(
        public readonly string $clientId,
        public readonly ?string $clientSecret = null,
        public readonly string $redirectUri = '',
        public readonly string $issuer = self::DEFAULT_ISSUER,
        public readonly array $scopes = ['openid', 'profile', 'email', 'phone', 'offline_access'],
        public readonly bool $organization = false,
        public readonly string $postLogoutRedirectUri = '',
    ) {
    }

    /** @return list<string> */
    public function scopeList(): array
    {
        $scopes = $this->scopes;
        if ($this->organization && ! in_array('orgs', $scopes, true)) {
            $scopes[] = 'orgs';
        }

        return $scopes;
    }

    public function issuer(): string
    {
        return rtrim($this->issuer, '/');
    }
}
