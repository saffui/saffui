import assert from "node:assert/strict";
import test from "node:test";
import { createBrowserClient, readBearerChallenge } from "../src/index.js";

const issuerOrigin = "https://id.example.test";
const issuer = issuerOrigin + "/realms/acme";
const applicationOrigin = "https://app.example.test";
const redirectUri = applicationOrigin + "/return?view=account";
const resourceOrigin = "https://resource.example.test";
const configuration = { issuerOrigin, realm: "acme", clientId: "web", redirectUri, resourceOrigins: [resourceOrigin] };
const stepUpHeader = 'Bearer error=insufficient_user_authentication, acr_values="2"';

function browser(t) {
  const entries = new Map();
  const navigation = [];
  const location = { origin: applicationOrigin, href: redirectUri, assign: (url) => navigation.push(new URL(url)) };
  const history = { state: {}, replaceState: (_state, _title, url) => { location.href = url; } };
  const sessionStorage = {
    getItem: (key) => entries.get(key) ?? null,
    setItem: (key, value) => entries.set(key, value),
    removeItem: (key) => entries.delete(key),
  };
  for (const [name, value] of Object.entries({ location, history, sessionStorage })) {
    const original = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { value, configurable: true });
    t.after(() => {
      if (original) Object.defineProperty(globalThis, name, original);
      else delete globalThis[name];
    });
  }
  const requests = [];
  let respond = () => tokenResponse("refresh-a");
  t.mock.method(globalThis, "fetch", (url, options) => {
    requests.push({ url, ...options });
    return respond();
  });
  return {
    entries, navigation, location, requests,
    respondWith: (handler) => { respond = handler; },
    returnFor(authorize, update = () => {}) {
      const callback = new URL(redirectUri);
      callback.searchParams.set("code", "returned-code");
      callback.searchParams.set("iss", issuer);
      callback.searchParams.set("state", authorize.searchParams.get("state"));
      update(callback.searchParams, callback);
      location.href = callback.href;
    },
  };
}

function writeTokenBody(refresh_token) {
  return { access_token: "access", token_type: "Bearer", expires_in: 300, id_token: "identity", refresh_token };
}

function tokenResponse(refresh_token) {
  return Response.json(writeTokenBody(refresh_token));
}

function challengeResponse(header, { url = resourceOrigin + "/article", status = 401, redirected = false } = {}) {
  const response = new Response(null, { status, headers: { "www-authenticate": header } });
  Object.defineProperties(response, { url: { value: url }, redirected: { value: redirected } });
  return response;
}

function assertNothingStarted(web) {
  assert.deepEqual(web.navigation, []);
  assert.deepEqual(web.requests, []);
  assert.equal(web.entries.size, 0);
}

test("the issuer cannot share the application's host name, on any port", (t) => {
  const web = browser(t);
  for (const [application, issuing] of [
    ["https://id.example.test:8443", "https://id.example.test"],
    ["https://id.example.test", "https://id.example.test:8443"],
    ["https://id.example.test", "https://ID.example.test."],
  ]) {
    web.location.origin = application;
    assert.throws(() => createBrowserClient({ ...configuration, issuerOrigin: issuing, redirectUri: application + "/return" }),
      { code: "shared_issuer_host" }, application + " " + issuing);
  }
  assertNothingStarted(web);
});

test("an application on a host name of its own may use the port of saffui", async (t) => {
  const web = browser(t);
  web.location.origin = "https://app.example.test:8443";
  const client = createBrowserClient({
    ...configuration, issuerOrigin: "https://id.example.test:8443", redirectUri: "https://app.example.test:8443/return",
  });
  await client.startLogin();
  assert.equal(web.navigation[0].origin, "https://id.example.test:8443");
});

test("a configuration that could send a code or a token elsewhere is refused before anything starts", (t) => {
  const web = browser(t);
  for (const [change, code] of [
    [{ issuerOrigin: "http://id.example.test" }, "invalid_origin"],
    [{ issuerOrigin: issuerOrigin + "/realms" }, "invalid_origin"],
    [{ redirectUri: "https://other.example.test/return" }, "invalid_redirect_uri"],
    [{ redirectUri: "https://user@app.example.test/return" }, "invalid_redirect_uri"],
    [{ redirectUri: "https://:secret@app.example.test/return" }, "invalid_redirect_uri"],
    [{ redirectUri: redirectUri + "#done" }, "invalid_redirect_uri"],
    [{ redirectUri: redirectUri + "&state=fixed" }, "invalid_redirect_uri"],
    [{ resourceOrigins: [issuerOrigin] }, "invalid_resource_origin"],
    ...["Acme", "acme/../other", "-acme", "acme-", "a".repeat(64)].map((realm) => [{ realm }, "invalid_client"]),
    ...["", "a b", "x".repeat(65)].map((clientId) => [{ clientId }, "invalid_client"]),
  ]) {
    assert.throws(() => createBrowserClient({ ...configuration, ...change }), { code }, JSON.stringify(change));
  }
  assertNothingStarted(web);
});

test("a sign-in without the openid scope is refused before anything starts", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  for (const scope of ["profile", "openidx"]) {
    await assert.rejects(client.startLogin({ scope }), { code: "openid_scope_required" }, scope);
  }
  assertNothingStarted(web);
});

test("the callback spends one transaction and exchanges the original PKCE verifier", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  await client.startLogin();
  const [authorize] = web.navigation;
  assert.equal(authorize.origin + authorize.pathname, issuer + "/oauth2/authorize");
  assert.equal(authorize.searchParams.get("response_type"), "code");
  assert.equal(authorize.searchParams.get("redirect_uri"), redirectUri);
  assert.equal(authorize.searchParams.get("code_challenge_method"), "S256");
  const state = authorize.searchParams.get("state");
  const nonce = authorize.searchParams.get("nonce");
  assert.match(state, /^[\w-]{43}$/);
  assert.match(nonce, /^[\w-]{43}$/);
  assert.notEqual(state, nonce);
  web.returnFor(authorize);
  const result = await client.finishLogin();
  assert.equal(result.expectedNonce, nonce);
  assert.equal(result.tokens.refresh_token, "refresh-a");
  assert.equal(web.location.href, redirectUri);
  const [request] = web.requests;
  assert.equal(request.url, issuer + "/oauth2/token");
  assert.equal(request.method, "POST");
  assert.equal(request.credentials, "omit");
  assert.equal(request.redirect, "error");
  assert.equal(request.body.get("redirect_uri"), redirectUri);
  assert.equal(request.body.get("code"), "returned-code");
  assert.equal(request.body.get("client_id"), "web");
  const verifier = request.body.get("code_verifier");
  assert.match(verifier, /^[\w-]{43}$/);
  assert.notEqual(verifier, state);
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  assert.equal(Buffer.from(hash).toString("base64url"), authorize.searchParams.get("code_challenge"));
  web.returnFor(authorize);
  await assert.rejects(client.finishLogin(), { code: "no_login_transaction" });
  assert.equal(web.location.href, redirectUri, "the replayed code left the address");
  assert.equal(web.requests.length, 1);
});

test("the browser PKCE computation agrees with RFC 7636 Appendix B", async (t) => {
  const web = browser(t);
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const values = [Buffer.alloc(32, 1), Buffer.from(verifier, "base64url"), Buffer.alloc(32, 2)];
  t.mock.method(crypto, "getRandomValues", (bytes) => { bytes.set(values.shift()); return bytes; });
  await createBrowserClient(configuration).startLogin();
  assert.equal(web.navigation[0].searchParams.get("code_challenge"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
});

test("a return of the wrong shape, issuer or state is refused before a grant and leaves the address", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  for (const change of [
    (p) => p.delete("state"),
    (p) => p.set("state", "wrong"),
    (p) => p.append("state", p.get("state")),
    (p) => p.set("iss", issuer + "/"),
    (p) => p.delete("iss"),
    (p) => p.append("iss", issuer),
    (p) => p.append("code", "another"),
    (p) => p.delete("code"),
    (p) => p.set("view", "other"),
    (_p, url) => { url.pathname = "/elsewhere"; },
    (_p, url) => { url.hash = "x"; },
  ]) {
    await client.startLogin();
    web.returnFor(web.navigation.at(-1), change);
    await assert.rejects(client.finishLogin(), { code: "invalid_callback" }, change.toString());
    assert.equal(web.entries.size, 0);
    assert.doesNotMatch(web.location.href, /[?&](code|state|iss)=/, change.toString());
  }
  assert.equal(web.requests.length, 0);
});

test("a refused authorization keeps the code a standard defines for it, and no other", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  for (const [error, reason, keepCode] of [
    ["login_required", "login_required"],
    ["access_denied", "access_denied", true],
    ["unmet_authentication_requirements", "unmet_authentication_requirements"],
    ["temporarily_unavailable", "temporarily_unavailable"],
    ["invalid_token", "other"],
    ["<b>login_required</b>", "other"],
  ]) {
    await client.startLogin();
    web.returnFor(web.navigation.at(-1), (p) => {
      if (!keepCode) p.delete("code");
      p.set("error", error);
      p.set("error_description", "told by the server");
    });
    await assert.rejects(client.finishLogin(), { code: "authorization_refused", reason, message: "authorization_refused" });
  }
  assert.equal(web.requests.length, 0);
});

test("a second preparation cannot race, while a new navigation replaces the old transaction", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  const first = client.startLogin();
  await assert.rejects(createBrowserClient(configuration).startLogin(), { code: "login_in_progress" });
  await first;
  await client.startLogin();
  assert.notEqual(web.navigation[0].searchParams.get("state"), web.navigation[1].searchParams.get("state"));
  web.returnFor(web.navigation[0]);
  await assert.rejects(client.finishLogin(), { code: "invalid_callback" });
  assert.deepEqual(web.requests, []);
  await client.startLogin();
  web.returnFor(web.navigation.at(-1));
  assert.equal((await client.finishLogin()).tokens.access_token, "access");
});

test("a sign-out during the preparation of a sign-in stops it before it navigates", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  const started = client.startLogin();
  client.startLogout();
  await assert.rejects(started, { code: "session_changed" });
  assert.deepEqual(web.navigation.map((url) => url.href), [issuer + "/oauth2/logout"]);
  assert.equal(web.entries.size, 0);
});

test("a navigation that fails leaves no transaction behind", async (t) => {
  const web = browser(t);
  web.location.assign = () => { throw new TypeError("blocked"); };
  await assert.rejects(createBrowserClient(configuration).startLogin(), { code: "authorization_navigation_failed" });
  assert.equal(web.entries.size, 0);
});

test("a transaction expires, or from a clock set back, and is still consumed before exchange", async (t) => {
  const web = browser(t);
  const clock = t.mock.method(Date, "now", () => 1000);
  const client = createBrowserClient(configuration);
  for (const later of [601_000, 999]) {
    clock.mock.mockImplementation(() => 1000);
    await client.startLogin();
    web.returnFor(web.navigation.at(-1));
    clock.mock.mockImplementation(() => later);
    await assert.rejects(client.finishLogin(), { code: "invalid_transaction" }, String(later));
    assert.equal(web.entries.size, 0);
    assert.equal(web.location.href, redirectUri, "the code left the address");
  }
  assert.equal(web.requests.length, 0);
});

test("a stored transaction of the wrong shape is refused before any exchange", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  for (const change of [
    () => null,
    (held) => ({ ...held, verifier: "short" }),
    ({ started, ...held }) => {
      Object.defineProperty(Object.prototype, "started", { value: started, configurable: true });
      t.after(() => delete Object.prototype.started);
      return held;
    },
  ]) {
    await client.startLogin();
    web.returnFor(web.navigation.at(-1));
    const [[key, held]] = web.entries;
    web.entries.set(key, JSON.stringify(change(JSON.parse(held))));
    await assert.rejects(client.finishLogin(), { code: "invalid_transaction" }, change.toString());
    assert.equal(web.entries.size, 0);
  }
  assert.equal(web.requests.length, 0);
});

test("the challenge parser handles schemes, quoted commas and escaped quotes", () => {
  assert.deepEqual(readBearerChallenge('Negotiate YWJj==, Basic realm="elsewhere", bEaReR error="insufficient_user_authentication", error_description="say \\"now\\", please", acr_values="2 1", max_age=0'),
    { error: "insufficient_user_authentication", acrValues: ["2", "1"], maxAge: 0 });
  for (const header of [
    'Bearer error="first", ERROR="second"',
    'Bearer error=invalid_token, Bearer error=invalid_token',
    'Bearer acr_values="gold"',
    'Bearer max_age=9007199254740992',
    'Bearer max_age="abc"',
    'Bearer realm="open',
    'Bearer hash=1, "orphan"',
    'Bearer abc',
    stepUpHeader + ', error_description="a\u0001b"',
    stepUpHeader + ', error_description="' + "a".repeat(8192) + '"',
  ]) assert.equal(readBearerChallenge(header), null, header.slice(0, 80));
});

test("step-up binds the resource and does not copy a requested scope", async (t) => {
  const web = browser(t);
  const clock = t.mock.method(Date, "now", () => 1000);
  const client = createBrowserClient(configuration);
  const header = 'Bearer error=insufficient_user_authentication, acr_values="2 1", max_age=0, scope=untrusted';
  for (const [bad, code] of [
    [challengeResponse(header, { url: "https://other.example.test/" }), "unexpected_resource"],
    [challengeResponse(header, { status: 403 }), "unexpected_resource"],
    [challengeResponse(header, { redirected: true }), "unexpected_resource"],
    [challengeResponse(header, { url: "" }), "unexpected_resource"],
    [challengeResponse('Bearer error=invalid_token, acr_values="2"'), "invalid_step_up_challenge"],
    [challengeResponse("Bearer error=insufficient_user_authentication"), "invalid_step_up_challenge"],
  ]) {
    await assert.rejects(client.startStepUp(bad), { code });
  }
  assert.deepEqual(web.navigation, []);
  await client.startStepUp(challengeResponse(header), { prompt: "none", scope: "openid profile" });
  const [authorize] = web.navigation;
  assert.equal(authorize.searchParams.get("scope"), "openid profile");
  assert.equal(authorize.searchParams.get("max_age"), "0");
  assert.equal(authorize.searchParams.get("acr_values"), "2 1");
  assert.equal(authorize.searchParams.has("prompt"), false);
  assert.deepEqual(JSON.parse(authorize.searchParams.get("claims")), {
    id_token: { acr: { essential: true, values: ["2", "1"] } },
  });
  web.returnFor(authorize);
  const result = await client.finishLogin();
  assert.equal(result.expectedMaxAge, 0);
  assert.deepEqual(result.expectedAcrValues, ["2", "1"]);
  await assert.rejects(client.startStepUp(challengeResponse(header.replace("2 1", "1 2"))),
    { code: "step_up_recently_completed" });
  assert.equal(web.navigation.length, 1);
  assert.equal(web.requests.length, 1);
  clock.mock.mockImplementation(() => 61_000);
  await client.startStepUp(challengeResponse(header));
  assert.equal(web.navigation.length, 2);
});

test("a step-up memory that cannot be read, or that lies ahead of the clock, counts as none", async (t) => {
  const web = browser(t);
  t.mock.method(Date, "now", () => 5000);
  const client = createBrowserClient(configuration);
  await client.startStepUp(challengeResponse(stepUpHeader));
  web.returnFor(web.navigation.at(-1));
  await client.finishLogin();
  const [[stepKey, held]] = web.entries;
  for (const written of ["{", ...[5001, 4999.5].map((at) => JSON.stringify({ ...JSON.parse(held), at }))]) {
    web.entries.set(stepKey, written);
    await client.startStepUp(challengeResponse(stepUpHeader));
    assert.equal(web.entries.has(stepKey), false, written);
  }
  assert.equal(web.navigation.length, 4);
});

test("concurrent renewal shares one exchange and late stale tokens are refused", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  const announced = Promise.withResolvers();
  const response = Promise.withResolvers();
  web.respondWith(() => { announced.resolve(); return response.promise; });
  const first = client.refreshTokens("old");
  await announced.promise;
  const second = client.refreshTokens("old");
  await assert.rejects(client.refreshTokens("different"), { code: "different_refresh_in_progress" });
  response.resolve(tokenResponse("next"));
  assert.equal((await first).refresh_token, "next");
  assert.equal((await second).refresh_token, "next");
  await assert.rejects(client.refreshTokens("old"), { code: "stale_refresh_token" });
  web.respondWith(() => tokenResponse("latest"));
  assert.equal((await client.refreshTokens("next")).refresh_token, "latest");
  await assert.rejects(client.refreshTokens("old"), { code: "stale_refresh_token" });
  assert.equal(web.requests.length, 2);
});

test("a renewal answered with a refusal, an outage, a malformed or an unrotated token is never sent again", async (t) => {
  const web = browser(t);
  for (const [answer, code] of [
    [() => new Response(null, { status: 400 }), "token_exchange_refused"],
    [() => new Response(null, { status: 502 }), "token_exchange_unavailable"],
    [() => new Response(null, { status: 503 }), "token_exchange_unavailable"],
    [() => new Response(null, { status: 504 }), "token_exchange_unavailable"],
    [() => Promise.reject(new TypeError("offline")), "token_exchange_failed"],
    [() => Response.json(null), "invalid_token_response"],
    [() => Response.json({ ...writeTokenBody("next"), access_token: "a b" }), "invalid_token_response"],
    [() => Response.json({ ...writeTokenBody("next"), token_type: "DPoP" }), "invalid_token_response"],
    [() => Response.json({ ...writeTokenBody("next"), expires_in: "300" }), "invalid_token_response"],
    [() => Response.json({ ...writeTokenBody("next"), expires_in: -1 }), "invalid_token_response"],
    [() => Response.json({ ...writeTokenBody("next"), scope: 1 }), "invalid_token_response"],
    [() => Response.json({ ...writeTokenBody("next"), id_token: "" }), "invalid_token_response"],
    [() => Response.json(writeTokenBody("a b")), "invalid_token_response"],
    [() => Response.json(writeTokenBody()), "invalid_rotation"],
    [() => tokenResponse("old"), "invalid_rotation"],
  ]) {
    const client = createBrowserClient(configuration);
    const before = web.requests.length;
    web.respondWith(answer);
    await assert.rejects(client.refreshTokens("old"), { code });
    await assert.rejects(client.refreshTokens("old"), { code: "refresh_requires_login" }, code);
    assert.equal(web.requests.length, before + 1, code);
  }
});

test("an ambiguous exchange blocks retries until a fresh login", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  web.respondWith(() => Response.json({ access_token: "bad" }));
  await assert.rejects(client.refreshTokens("old"), { code: "invalid_token_response" });
  await assert.rejects(client.refreshTokens("old"), { code: "refresh_requires_login" });
  assert.equal(web.requests.length, 1);
  await client.startLogin();
  web.returnFor(web.navigation.at(-1));
  web.respondWith(() => tokenResponse("fresh"));
  await client.finishLogin();
  web.respondWith(() => tokenResponse("rotated"));
  assert.equal((await client.refreshTokens("fresh")).refresh_token, "rotated");
});

test("a sign-in that grants no refresh token leaves nothing to renew", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  web.respondWith(() => Response.json(writeTokenBody()));
  await client.startLogin();
  web.returnFor(web.navigation.at(-1));
  await client.finishLogin();
  await assert.rejects(client.refreshTokens("unknown"), { code: "refresh_requires_login" });
  assert.equal(web.requests.length, 1);
});

test("sign-out sends the hint, the return address as written and the state, and forgets the sign-in", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  await client.startStepUp(challengeResponse(stepUpHeader));
  web.returnFor(web.navigation.at(-1));
  await client.finishLogin();
  await client.startLogin();
  assert.equal(web.entries.size, 2, "a step-up memory and a transaction");
  // As on a browser that predates URLSearchParams.size.
  const size = Object.getOwnPropertyDescriptor(URLSearchParams.prototype, "size");
  Object.defineProperty(URLSearchParams.prototype, "size", { get: () => undefined, configurable: true });
  t.after(() => Object.defineProperty(URLSearchParams.prototype, "size", size));
  client.startLogout({ idTokenHint: "identity", postLogoutRedirectUri: applicationOrigin, state: "logout-state" });
  const logout = web.navigation.at(-1);
  assert.equal(logout.origin + logout.pathname, issuer + "/oauth2/logout");
  assert.equal(logout.searchParams.get("id_token_hint"), "identity");
  assert.equal(logout.searchParams.get("post_logout_redirect_uri"), applicationOrigin);
  assert.equal(logout.searchParams.get("state"), "logout-state");
  assert.equal(web.entries.size, 0);
});

test("a sign-out that saffui could not send back is refused before it leaves", (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  for (const [request, code] of [
    [{ postLogoutRedirectUri: applicationOrigin + "/signed-out" }, "logout_hint_required"],
    [{ idTokenHint: "identity", postLogoutRedirectUri: "https://other.example.test/" }, "invalid_redirect_uri"],
    [{ idTokenHint: "a b" }, "invalid_logout_hint"],
  ]) {
    assert.throws(() => client.startLogout(request), { code }, code);
  }
  assert.deepEqual(web.navigation, []);
});

test("an exchange in flight at sign-out cannot install its tokens", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  const announced = Promise.withResolvers();
  const response = Promise.withResolvers();
  web.respondWith(() => { announced.resolve(); return response.promise; });
  const refresh = client.refreshTokens("old");
  await announced.promise;
  client.startLogout({ idTokenHint: "identity" });
  response.resolve(tokenResponse("late"));
  await assert.rejects(refresh, { code: "session_changed" });
  await assert.rejects(client.refreshTokens("late"), { code: "refresh_requires_login" });
  assert.equal(web.requests.length, 1);
});

test("a sign-out during the exchange of a code cannot install its tokens", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  await client.startStepUp(challengeResponse(stepUpHeader));
  web.returnFor(web.navigation.at(-1));
  const announced = Promise.withResolvers();
  const response = Promise.withResolvers();
  web.respondWith(() => { announced.resolve(); return response.promise; });
  const finished = client.finishLogin();
  await announced.promise;
  client.startLogout();
  response.resolve(tokenResponse("late"));
  await assert.rejects(finished, { code: "session_changed" });
  await assert.rejects(client.refreshTokens("late"), { code: "refresh_requires_login" });
  assert.equal(web.entries.size, 0, "neither a transaction nor a step-up memory");
  assert.equal(web.requests.length, 1);
});

test("a renewal in flight while a sign-in finishes cannot replace its tokens", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  await client.startLogin();
  web.returnFor(web.navigation.at(-1));
  const announced = Promise.withResolvers();
  const response = Promise.withResolvers();
  web.respondWith(() => { announced.resolve(); return response.promise; });
  const renewal = client.refreshTokens("old");
  await announced.promise;
  web.respondWith(() => tokenResponse("fresh"));
  await client.finishLogin();
  response.resolve(tokenResponse("renewed"));
  await assert.rejects(renewal, { code: "session_changed" });
  web.respondWith(() => tokenResponse("rotated"));
  assert.equal((await client.refreshTokens("fresh")).refresh_token, "rotated");
  assert.equal(web.requests.length, 3);
});

test("a sign-in whose exchange fails leaves renewal closed", async (t) => {
  const web = browser(t);
  const client = createBrowserClient(configuration);
  await client.startLogin();
  web.returnFor(web.navigation.at(-1));
  web.respondWith(() => new Response(null, { status: 400 }));
  await assert.rejects(client.finishLogin(), { code: "token_exchange_refused" });
  await assert.rejects(client.refreshTokens("old"), { code: "refresh_requires_login" });
  assert.equal(web.requests.length, 1);
});
