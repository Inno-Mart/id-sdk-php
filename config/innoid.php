<?php

return [
    // https://id.innomart.uz, or your local Inno ID while developing
    'issuer' => env('INNOID_ISSUER', 'https://id.innomart.uz'),
    'client_id' => env('INNOID_CLIENT_ID'),
    // null for public clients
    'client_secret' => env('INNOID_CLIENT_SECRET'),
    // must be one of the client's redirect URIs, e.g. https://crm.innomart.uz/auth/innoid/callback
    'redirect_uri' => env('INNOID_REDIRECT_URI'),
    'post_logout_redirect_uri' => env('INNOID_POST_LOGOUT_REDIRECT_URI', ''),
    'scopes' => ['openid', 'profile', 'email', 'phone', 'offline_access'],

    // true for products that only work inside a company (Inno-CRM):
    // the person picks a company and the tokens carry org_id and roles.
    'organization' => (bool) env('INNOID_ORGANIZATION', false),

    // Register /auth/innoid/{login,callback,logout,backchannel,events}.
    'routes' => true,
    'prefix' => 'auth/innoid',
    'middleware' => ['web'],
    // Where to go after signing in when there is no intended URL.
    'home' => '/',
];
