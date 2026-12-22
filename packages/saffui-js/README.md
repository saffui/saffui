# saffui-js

An ESM browser client for saffui. It uses the authorization code flow with
S256 PKCE, supports refresh token rotation, and starts sign-out and step-up
authentication by browser navigation.

The package is not published to npm. Copy `src/index.js` from a tagged
commit of this repository into the application, or link this directory,
and check that what you copied matches that commit. It needs a browser
with Web Crypto and `Object.hasOwn`: Chrome and Edge 93, Firefox 92,
Safari 15.4 or later.

Register a public client with the exact HTTPS callback URI. Serve the
application on a host name of its own, other than saffui's. A browser
sends saffui's cookies to every port of its host name, so an application
on that host, whatever its port, could read or replace the session of
each person. The client refuses an issuer on the application's host name.

If the deployment has no native CORS support, configure the reverse proxy
to allow the specific application origin on the realm's `/oauth2/token` path
only. Return `Access-Control-Allow-Origin` for that origin and
`Vary: Origin` on every response of that path, success or error, including
those the proxy writes itself. Do not enable credentialed CORS.
Token requests omit cookies and use a form body without custom
headers. A cross-origin protected resource must expose
`WWW-Authenticate` before the client can read its challenges.

```js
import { createBrowserClient } from "./saffui-js/src/index.js";

const client = createBrowserClient({
  issuerOrigin: "https://id.example",
  realm: "acme",
  clientId: "browser",
  redirectUri: "https://app.example/return",
  resourceOrigins: ["https://api.example"],
});

// On an explicit sign-in action:
await client.startLogin({ scope: "openid profile" });

// On the callback page, before loading external content or navigating:
const { tokens, expectedNonce, expectedAcrValues, expectedMaxAge } = await client.finishLogin();
```

The callback must return to the same tab. Run it before external scripts
or subresource requests, and serve it with a restrictive referrer policy.
The client removes the code, `state` and `iss` from the address first,
even when it refuses the return. The transaction in `sessionStorage`
expires after ten minutes and is consumed once. Starting over replaces the
old transaction. Open unrelated tabs with `noopener` so the browser does
not copy the transaction.

Every refusal throws a `SaffuiError` whose `code` names it. When saffui
refuses the authorization, the code is `authorization_refused` and
`reason` is the error saffui returned, such as `login_required` or
`access_denied`, if a standard defines it, and `other` otherwise. Treat
`reason` as a hint for the interface, never as a security decision.

Keep the returned tokens in memory. The client does not validate an ID
token or establish an application identity. `expectedNonce`,
`expectedAcrValues` and `expectedMaxAge` are what the sign-in asked for,
not what it reached. If the application uses an ID token, validate it as
specified by OpenID Connect, and compare these values with its `nonce`,
`acr` and `auth_time`; they never replace them. A backend for frontend can
instead keep OAuth tokens outside the browser.

Use `refreshTokens(refreshToken)` on the same client instance and replace
the old tokens with the successful result. A late call with a spent
token is rejected locally. After an ambiguous failure, start a new
sign-in. `token_exchange_unavailable` means the token endpoint, or the
proxy in front of it, answered 502, 503 or 504. `token_exchange_failed`
is also what an outage looks like when the proxy answers without CORS
headers. After either, wait a random delay of several seconds before
the new sign-in, and never start it in a loop or as each tab loads.
Other tabs and client instances have their own state. If the application
chooses shared token storage, serialize refresh with Web Locks and read
and replace the current token inside the same lock.

Call `startStepUp(response, options)` at most once for the affected operation
with the original response from an allowed resource. The client allows
only a 401 Bearer challenge carrying `insufficient_user_authentication`
and a supported `acr_values` or `max_age`. Use the returned tokens for any
new request only after the application determines it is safe to retry.
The protected resource remains responsible for checking the token.

Call `startLogout({ idTokenHint })` to navigate to saffui sign-out. A hint
for the current browser session can avoid a confirmation page. A
`postLogoutRedirectUri` must already be registered with saffui, and is
sent exactly as written. The caller owns its logout `state` and clears its
in-memory token copies. The identity hint is in the URL, so avoid query
strings in access logs for this endpoint. An offline grant can outlive
browser sign-out.

Run `npm ci --ignore-scripts` and `npm test` with the Node version in
`.node-version`. The package has no npm dependencies.
