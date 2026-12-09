<?php

namespace InnoId\Laravel\Http;

use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Auth;
use InnoId\Client;
use InnoId\InnoIdException;
use InnoId\Laravel\Events\EventReceived;
use InnoId\Laravel\Events\SignedIn;
use InnoId\Laravel\Events\SignedOut;
use InnoId\Pending;

class InnoIdController extends Controller
{
    public function __construct(private readonly Client $innoid)
    {
    }

    /** ?org=<id or slug> shows the company's branded sign-in; ?prompt=select_account etc. */
    public function login(Request $request)
    {
        [$url, $pending] = $this->innoid->authorizationUrl(array_filter([
            'organization' => $request->query('org'),
            'prompt' => $request->query('prompt'),
            'login_hint' => $request->query('login_hint'),
            'locale' => app()->getLocale(),
        ]));
        $request->session()->put('innoid.pending', $pending->toArray());

        return redirect()->away($url);
    }

    public function callback(Request $request)
    {
        $pending = Pending::fromArray($request->session()->pull('innoid.pending'));
        try {
            [$tokens, $claims] = $this->innoid->exchange($request->query(), $pending);
        } catch (InnoIdException $e) {
            // Cancelled or no session for prompt=none: back to the start.
            report($e);

            return redirect(config('innoid.home', '/'))->with('innoid.error', $e->oauthError ?? 'failed');
        }

        $event = new SignedIn($claims, $tokens);
        event($event);
        if ($event->user) {
            Auth::login($event->user, $event->remember);
        }
        $request->session()->regenerate();
        $request->session()->put('innoid', [
            'sub' => $claims->subject,
            'sid' => $claims->sessionId,
            'org_id' => $claims->orgId,
            'id_token' => $tokens->idToken,
            'refresh_token' => $tokens->refreshToken,
            'expires_at' => $tokens->expiresAt,
        ]);

        return redirect()->intended(config('innoid.home', '/'));
    }

    /** Sign out here and in Inno ID. */
    public function logout(Request $request)
    {
        $stored = (array) $request->session()->get('innoid', []);
        if (! empty($stored['refresh_token'])) {
            try {
                $this->innoid->revoke($stored['refresh_token']);
            } catch (InnoIdException $e) {
                report($e);
            }
        }
        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect()->away($this->innoid->logoutUrl($stored['id_token'] ?? null));
    }

    public function backchannel(Request $request)
    {
        try {
            $t = $this->innoid->verifyLogoutToken((string) $request->input('logout_token'));
        } catch (InnoIdException) {
            return response()->json(['error' => 'invalid_request'], 400)->header('Cache-Control', 'no-store');
        }
        event(new SignedOut($t['sub'], $t['sid']));

        return response('', 200)->header('Cache-Control', 'no-store');
    }

    public function events(Request $request)
    {
        try {
            $e = $this->innoid->verifyEventToken((string) $request->input('event_token'));
        } catch (InnoIdException) {
            return response('', 400);
        }
        event(new EventReceived($e));

        return response('', 200);
    }
}
