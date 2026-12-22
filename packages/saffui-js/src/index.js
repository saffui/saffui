/** @typedef {{issuerOrigin: string, realm: string, clientId: string, redirectUri: string, resourceOrigins?: string[]}} BrowserClientOptions */
/** @typedef {{scope?: string, prompt?: 'none' | 'login' | 'consent' | 'login consent', uiLocales?: string}} LoginOptions */
/** @typedef {{error?: string, acrValues?: string[], maxAge?: number}} BearerChallenge */
/** @typedef {{access_token: string, token_type: string, expires_in: number, scope?: string, id_token?: string, refresh_token?: string}} Tokens */
/** @typedef {{tokens: Tokens, expectedNonce: string, expectedAcrValues?: string[], expectedMaxAge?: number}} LoginResult */

const token = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
const parameter = new RegExp(
  '^(' + token + ')\\s*=\\s*(?:"((?:[^"\\\\]|\\\\.)*)"|(' + token + '))$',
);
const scheme = new RegExp('^(' + token + ')(?:[ \\t]+(.+))?$');
const token68 = /^[a-zA-Z0-9._~+/\-]+=*$/;
const privateValue = /^[a-zA-Z0-9_-]{43}$/;
const responseParameters = ["code", "error", "error_description", "error_uri", "iss", "state"];
// The codes of RFC 6749 section 4.1.2.1, OpenID Connect Core 1.0 section
// 3.1.2.6 and Unmet Authentication Requirements 1.0. Any other is "other".
const authorizationErrors = new Set([
  "invalid_request", "unauthorized_client", "access_denied", "unsupported_response_type", "invalid_scope",
  "server_error", "temporarily_unavailable", "interaction_required", "login_required",
  "account_selection_required", "consent_required", "invalid_request_uri", "invalid_request_object",
  "request_not_supported", "request_uri_not_supported", "registration_not_supported",
  "unmet_authentication_requirements",
]);
const unavailableStatuses = new Set([502, 503, 504]);
const loginLifetime = 600_000;
const stepUpDelay = 60_000;
const starting = new Set();

export class SaffuiError extends Error {
  /** @param {string} code @param {string} [reason] */
  constructor(code, reason) {
    super(code);
    this.name = "SaffuiError";
    this.code = code;
    this.reason = reason;
  }
}

function refuse(code, reason) {
  throw new SaffuiError(code, reason);
}

function readOrigin(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return refuse("invalid_origin");
  }
  if (url.protocol !== "https:" || url.href !== url.origin + "/"
      || url.username || url.password) {
    refuse("invalid_origin");
  }
  return url.origin;
}

function readHostName(origin) {
  return new URL(origin).hostname.replace(/\.$/, "");
}

function readRedirect(value, applicationOrigin) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return refuse("invalid_redirect_uri");
  }
  if (url.origin !== applicationOrigin || url.username || url.password || url.href.includes("#")
      || responseParameters.some((name) => url.searchParams.has(name))) {
    refuse("invalid_redirect_uri");
  }
  return url;
}

function writeBase64url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function drawValue() {
  return writeBase64url(crypto.getRandomValues(new Uint8Array(32)));
}

async function digestValue(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return writeBase64url(new Uint8Array(digest));
}

function splitChallenges(header) {
  if (!header || header.length > 8192 || /[\x00-\x08\x0a-\x1f\x7f]/.test(header)) {
    return [];
  }
  const pieces = [];
  let quoted = false;
  let escaped = false;
  let start = 0;
  for (let index = 0; index < header.length; index++) {
    const character = header[index];
    if (escaped) {
      escaped = false;
    } else if (quoted && character === "\\") {
      escaped = true;
    } else if (character === '"') {
      quoted = !quoted;
    } else if (!quoted && character === ",") {
      pieces.push(header.slice(start, index).trim());
      start = index + 1;
    }
  }
  if (quoted) {
    return [];
  }
  pieces.push(header.slice(start).trim());
  return pieces.filter(Boolean);
}

/**
 * Read one unambiguous Bearer challenge from a WWW-Authenticate field.
 * An invalid or ambiguous field returns null.
 * @param {string | null} header
 * @returns {BearerChallenge | null}
 */
export function readBearerChallenge(header) {
  let current;
  let bearer;
  for (const piece of splitChallenges(header)) {
    let field = parameter.exec(piece);
    if (!field) {
      const match = scheme.exec(piece);
      if (!match) {
        return null;
      }
      const [, name, value] = match;
      current = { fields: new Map(), hasToken: Boolean(value && token68.test(value)) };
      if (name.toLowerCase() === "bearer") {
        if (bearer) {
          return null;
        }
        bearer = current;
      }
      if (!value || current.hasToken) {
        continue;
      }
      field = parameter.exec(value);
    }
    if (!current || !field || current.hasToken) {
      return null;
    }
    const name = field[1].toLowerCase();
    if (current.fields.has(name)) {
      return null;
    }
    current.fields.set(name, field[2]?.replace(/\\(.)/g, "$1") ?? field[3]);
  }
  if (!bearer || bearer.hasToken) {
    return null;
  }
  const error = bearer.fields.get("error");
  const levels = bearer.fields.get("acr_values");
  const age = bearer.fields.get("max_age");
  const acrValues = levels?.split(/ +/);
  const maxAge = age === undefined ? undefined : Number(age);
  if ((levels !== undefined && !acrValues.every((level) => level === "1" || level === "2"))
      || (age !== undefined && (!/^\d+$/.test(age) || !Number.isSafeInteger(maxAge)))) {
    return null;
  }
  return { error, acrValues: acrValues && [...new Set(acrValues)], maxAge };
}

function writeStepUpKey({ acrValues, maxAge }) {
  return JSON.stringify([acrValues?.slice().sort() ?? [], maxAge ?? null]);
}

// A memory that cannot be read, or that a clock set back puts ahead of now,
// counts as none and is dropped.
function readStepUpMemory(key, now) {
  const held = sessionStorage.getItem(key);
  if (held === null) return null;
  let memory = null;
  try {
    memory = JSON.parse(held);
  } catch {}
  if (typeof memory?.key === "string" && Number.isSafeInteger(memory.at) && memory.at <= now) {
    return memory;
  }
  sessionStorage.removeItem(key);
  return null;
}

function readTransaction(value) {
  let transaction;
  try {
    transaction = JSON.parse(value);
  } catch {
    return refuse("invalid_transaction");
  }
  const now = Date.now();
  if (!transaction || !Object.hasOwn(transaction, "started")
      || !Number.isSafeInteger(transaction.started) || transaction.started > now
      || now - transaction.started >= loginLifetime
      || ![transaction.state, transaction.verifier, transaction.nonce]
        .every((value) => typeof value === "string" && privateValue.test(value))) {
    refuse("invalid_transaction");
  }
  return transaction;
}

function readCallback(url, redirect, issuer, transaction) {
  const parameters = new URLSearchParams(url.search);
  const state = parameters.getAll("state");
  const issuers = parameters.getAll("iss");
  const codes = parameters.getAll("code");
  const errors = parameters.getAll("error");
  const repeated = responseParameters.some((name) => parameters.getAll(name).length > 1);
  for (const name of responseParameters) {
    parameters.delete(name);
  }
  if (url.origin !== redirect.origin || url.pathname !== redirect.pathname || url.href.includes("#")
      || parameters.toString() !== redirect.searchParams.toString()) {
    refuse("invalid_callback");
  }
  if (repeated || state[0] !== transaction.state || issuers[0] !== issuer) {
    refuse("invalid_callback");
  }
  if (errors.length) {
    refuse("authorization_refused", authorizationErrors.has(errors[0]) ? errors[0] : "other");
  }
  if (!codes[0]) {
    refuse("invalid_callback");
  }
  return codes[0];
}

function isToken(value) {
  return typeof value === "string" && value.length > 0 && value.length <= 32768
    && !/[^\x21-\x7e]/.test(value);
}

/** @param {BrowserClientOptions} options */
export function createBrowserClient({ issuerOrigin, realm, clientId, redirectUri, resourceOrigins = [] }) {
  const origin = readOrigin(issuerOrigin);
  const applicationOrigin = readOrigin(location.origin);
  // A browser sends the cookies of saffui to every port of its host name.
  if (readHostName(applicationOrigin) === readHostName(origin)) {
    refuse("shared_issuer_host");
  }
  const redirect = readRedirect(redirectUri, applicationOrigin);
  if (typeof realm !== "string" || !realm || realm.length > 63 || /[^a-z0-9-]/.test(realm)
      || realm.startsWith("-") || realm.endsWith("-") || typeof clientId !== "string"
      || !clientId || clientId.length > 64 || /[^a-zA-Z0-9._-]/.test(clientId)) {
    refuse("invalid_client");
  }

  const resources = new Set(resourceOrigins.map(readOrigin));
  if (resources.has(origin)) {
    refuse("invalid_resource_origin");
  }
  const issuer = origin + "/realms/" + realm;
  const storageKey = "saffui:login:v1:" + JSON.stringify([issuer, clientId]);
  const stepKey = storageKey + ":step-up";
  let generation = 0;
  let currentRefresh;
  let refreshBlocked = false;
  let inFlight;

  /** @returns {Promise<Tokens>} */
  async function requestTokens(parameters) {
    let response;
    let reply;
    try {
      response = await fetch(issuer + "/oauth2/token", {
        method: "POST",
        credentials: "omit",
        redirect: "error",
        body: new URLSearchParams({ client_id: clientId, ...parameters }),
      });
      reply = response.ok ? await response.json() : null;
    } catch {
      return refuse("token_exchange_failed");
    }
    if (unavailableStatuses.has(response.status)) {
      refuse("token_exchange_unavailable");
    }
    if (!response.ok) {
      refuse("token_exchange_refused");
    }
    if (!reply || !isToken(reply.access_token) || reply.token_type !== "Bearer"
        || !Number.isSafeInteger(reply.expires_in) || reply.expires_in < 0
        || (reply.scope !== undefined && typeof reply.scope !== "string")
        || [reply.refresh_token, reply.id_token].some((value) => value !== undefined && !isToken(value))) {
      refuse("invalid_token_response");
    }
    const { access_token, token_type, expires_in, scope, id_token, refresh_token } = reply;
    return { access_token, token_type, expires_in, scope, id_token, refresh_token };
  }

  /** @param {LoginOptions} options @param {BearerChallenge} [requirements] */
  async function beginLogin({ scope = "openid", prompt, uiLocales }, requirements) {
    if (starting.has(storageKey)) {
      refuse("login_in_progress");
    }
    if (typeof scope !== "string" || !scope.split(" ").includes("openid")) {
      refuse("openid_scope_required");
    }
    const active = generation;
    // Held before the first await, so a second preparation on this page finds it.
    starting.add(storageKey);
    try {
      const transaction = {
        state: drawValue(), verifier: drawValue(), nonce: drawValue(), started: Date.now(), requirements,
      };
      const query = new URLSearchParams({
        response_type: "code", response_mode: "query", client_id: clientId, redirect_uri: redirectUri,
        scope, state: transaction.state, nonce: transaction.nonce, code_challenge_method: "S256",
        code_challenge: await digestValue(transaction.verifier),
      });
      if (prompt) query.set("prompt", prompt);
      if (uiLocales) query.set("ui_locales", uiLocales);
      if (requirements?.acrValues) {
        query.set("acr_values", requirements.acrValues.join(" "));
        query.set("claims", JSON.stringify({ id_token: { acr: { essential: true, values: requirements.acrValues } } }));
      }
      if (requirements?.maxAge !== undefined) query.set("max_age", String(requirements.maxAge));
      if (active !== generation) refuse("session_changed");
      const held = JSON.stringify(transaction);
      sessionStorage.setItem(storageKey, held);
      try {
        location.assign(issuer + "/oauth2/authorize?" + query);
      } catch {
        if (sessionStorage.getItem(storageKey) === held) sessionStorage.removeItem(storageKey);
        refuse("authorization_navigation_failed");
      }
    } finally {
      starting.delete(storageKey);
    }
  }

  function startLogin(options = {}) {
    return beginLogin(options);
  }

  async function startStepUp(response, options = {}) {
    if (!(response instanceof Response) || response.status !== 401 || !response.url || response.redirected
        || !resources.has(new URL(response.url).origin)) {
      refuse("unexpected_resource");
    }
    const requirements = readBearerChallenge(response.headers.get("www-authenticate"));
    if (requirements?.error !== "insufficient_user_authentication"
        || (!requirements.acrValues && requirements.maxAge === undefined)) {
      refuse("invalid_step_up_challenge");
    }
    const now = Date.now();
    const memory = readStepUpMemory(stepKey, now);
    if (memory?.key === writeStepUpKey(requirements) && now - memory.at < stepUpDelay) {
      refuse("step_up_recently_completed");
    }
    return beginLogin({ ...options, prompt: options.prompt === "none" ? undefined : options.prompt }, requirements);
  }

  /** @returns {Promise<LoginResult>} */
  async function finishLogin() {
    const url = new URL(location.href);
    // Spent before it is read: a replayed or stale return finds nothing.
    const held = sessionStorage.getItem(storageKey);
    sessionStorage.removeItem(storageKey);
    // The code leaves the address and its history entry before any refusal.
    if (responseParameters.some((name) => url.searchParams.has(name))) {
      const cleaned = new URL(url);
      for (const name of responseParameters) cleaned.searchParams.delete(name);
      history.replaceState(history.state, "", cleaned.href);
    }
    if (held === null) refuse("no_login_transaction");
    const transaction = readTransaction(held);
    const code = readCallback(url, redirect, issuer, transaction);
    const active = ++generation;
    refreshBlocked = true;
    const tokens = await requestTokens({
      grant_type: "authorization_code", code, redirect_uri: redirectUri, code_verifier: transaction.verifier,
    });
    const next = tokens.refresh_token && await digestValue(tokens.refresh_token);
    if (generation !== active) refuse("session_changed");
    if (transaction.requirements) {
      sessionStorage.setItem(stepKey, JSON.stringify({ key: writeStepUpKey(transaction.requirements), at: Date.now() }));
    }
    currentRefresh = next;
    refreshBlocked = !next;
    const { acrValues, maxAge } = transaction.requirements ?? {};
    return { tokens, expectedNonce: transaction.nonce, expectedAcrValues: acrValues, expectedMaxAge: maxAge };
  }

  async function rotateTokens(refreshToken, active) {
    const presented = await digestValue(refreshToken);
    if (active !== generation || refreshBlocked) refuse("refresh_requires_login");
    if (currentRefresh && currentRefresh !== presented) refuse("stale_refresh_token");
    // Closed before the POST: after an ambiguous answer the token may be spent,
    // and saffui ends the whole family when a spent token comes back.
    refreshBlocked = true;
    const tokens = await requestTokens({ grant_type: "refresh_token", refresh_token: refreshToken });
    if (!tokens.refresh_token || tokens.refresh_token === refreshToken) refuse("invalid_rotation");
    const next = await digestValue(tokens.refresh_token);
    if (active !== generation) refuse("session_changed");
    currentRefresh = next;
    refreshBlocked = false;
    return tokens;
  }

  function refreshTokens(refreshToken) {
    if (inFlight?.active === generation) {
      return inFlight.value === refreshToken
        ? inFlight.promise
        : Promise.reject(new SaffuiError("different_refresh_in_progress"));
    }
    if (refreshBlocked || !isToken(refreshToken)) {
      return Promise.reject(new SaffuiError("refresh_requires_login"));
    }
    const active = generation;
    const promise = rotateTokens(refreshToken, active).finally(() => {
      if (inFlight?.promise === promise) inFlight = undefined;
    });
    inFlight = { value: refreshToken, promise, active };
    return promise;
  }

  function startLogout({ idTokenHint, postLogoutRedirectUri, state } = {}) {
    const query = new URLSearchParams();
    if (idTokenHint !== undefined) {
      if (!isToken(idTokenHint)) refuse("invalid_logout_hint");
      query.set("id_token_hint", idTokenHint);
    }
    if (postLogoutRedirectUri !== undefined) {
      if (!idTokenHint) refuse("logout_hint_required");
      readRedirect(postLogoutRedirectUri, applicationOrigin);
      // Sent as written: saffui compares it with the registered address as a string.
      query.set("post_logout_redirect_uri", postLogoutRedirectUri);
    }
    if (state !== undefined) query.set("state", state);
    ++generation;
    currentRefresh = undefined;
    refreshBlocked = true;
    sessionStorage.removeItem(storageKey);
    sessionStorage.removeItem(stepKey);
    const written = query.toString();
    location.assign(issuer + "/oauth2/logout" + (written ? "?" + written : ""));
  }

  return { startLogin, finishLogin, startStepUp, refreshTokens, startLogout };
}
