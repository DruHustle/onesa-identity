import assert from "node:assert/strict";
import policy from "../auth0/post-login.cjs";
import { authenticatorCode } from "../src/authenticator.js";
import { createApp } from "../src/web.js";
import { openStore } from "../src/store.js";

export const origin = "https://identity.onesa.test", issuer = "https://auth.onesa.test/";
export const ns = "https://onesa.eu/claims/";
export const codePath = "/account/pasofi-authenticator";
const policyKey = "controlled-test-key";
const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const cookiePair = value => value?.split(";")[0];

// The real rule and the real policy service together. Only Auth0 and the
// browsers are played here, so a sign-in runs through every real step.
export function signInWorld(t, resources, path = ":memory:") {
  const store = openStore(path);
  t.after(() => store.db.close());
  const app = createApp(store, { origin, issuer, clientId: "account-ui", policyKey,
    authenticatorKey: Buffer.alloc(32, 7), resources: new Map(Object.entries(resources)) }, {});
  const call = (path, method = "GET", body, headers = {}) =>
    app(new Request(origin + path, { method, headers, ...(body === undefined ? {} : { body }) }));
  const requests = [], logs = [], keys = new Map();
  t.mock.method(globalThis, "fetch", async (url, options) => {
    requests.push({ path: new URL(url).pathname, body: JSON.parse(options.body) });
    return app(new Request(url, { method: options.method, headers: options.headers, body: options.body }));
  });
  t.mock.method(console, "log", line => logs.push(line));

  // An active person with one role in each product given.
  function person(subject, roles) {
    const { id } = store.register(issuer, subject, subject.split("|")[1] + "@example.test");
    const change = value => store.change("test", id,
      store.one("SELECT revision FROM accounts WHERE id=?", id).revision, value);
    change({ kind: "status", status: "active" });
    for (const [product, role] of Object.entries(roles)) change({ kind: "grant", product, role, status: "active" });
    return { id, subject, change };
  }

  // Runs the rule once, as Auth0 does for a sign-in, its continuation or a renewal.
  async function run(handler, event) {
    const answer = { claims: {}, idClaims: {}, denials: [], redirects: [] };
    await policy[handler](event, {
      access: { deny: reason => answer.denials.push(reason) },
      redirect: { canRedirect: () => event.transaction.protocol === "oidc-basic-profile",
        sendUserTo: (to, { query }) => answer.redirects.push({ to, ticket: query.ticket }) },
      transaction: { setMetadata: (name, value) => { event.transaction.metadata[name] = value; } },
      accessToken: { setCustomClaim: (name, value) => { answer.claims[name] = value; } },
      idToken: { setCustomClaim: (name, value) => { answer.idClaims[name] = value; } },
    });
    return answer;
  }
  const event = ({ who, client, audience, session, protocol, redirectUri, prompt = [], acr = [], query = {}, body = {},
    passwordReset, password = new Date() }) => ({
    transaction: { protocol, acr_values: acr, prompt, metadata: {}, ...(redirectUri ? { redirect_uri: redirectUri } : {}) },
    request: { query, body },
    user: { user_id: who.subject, email: who.subject.split("|")[1] + "@example.test", email_verified: true,
      ...(passwordReset ? { last_password_reset: passwordReset } : {}) },
    client: { client_id: client }, resource_server: { identifier: audience }, ...(session ? { session: { id: session } } : {}),
    secrets: { POLICY_ORIGIN: origin, POLICY_URL: origin + "/internal/decision", POLICY_KEY: policyKey },
    authentication: { methods: [{ name: "pwd", timestamp: password.toISOString() }] },
  });

  let transactions = 0;
  // A sign-in up to the point where the rule issues tokens, refuses, or sends
  // the browser to the code page. That address and `state` are all the person
  // who started the sign-in ever sees.
  async function begin(at) {
    const started = event({ protocol: "oidc-basic-profile", redirectUri: "https://product.onesa.test/callback", ...at });
    const answer = await run("onExecutePostLogin", started);
    const state = "state-of-auth0-transaction-" + String(++transactions).padStart(6, "0");
    return { ...answer, state, who: at.who,
      address: answer.redirects.length ? codePath + "?" + new URLSearchParams({ ticket: answer.redirects[0].ticket, state }) : null,
      // Auth0 takes any browser that comes back with the right state, and
      // replaces the request's parameters with the ones of /continue.
      finish: (receipt, changes = {}) => run("onContinuePostLogin", { ...started,
        request: { query: { state, ...(receipt === undefined ? {} : { onesa_browser_receipt: receipt }) }, body: {} }, ...changes }) };
  }
  // The address a finished code page sends its browser to.
  function returned(html) {
    const target = html.match(/http-equiv="refresh" content="0;url=([^"]+)"/)?.[1].replaceAll("&amp;", "&");
    if (!target) return null;
    const url = new URL(target);
    assert.equal(url.origin + url.pathname, issuer + "continue");
    return { state: url.searchParams.get("state"), receipt: url.searchParams.get("onesa_browser_receipt") ?? undefined };
  }
  // A browser opens the code page, with its trusted-browser cookie if it has one.
  async function openPage(transaction, trusted) {
    const bound = await call(transaction.address);
    const flow = cookiePair(bound.headers.getSetCookie()[0]);
    const cookie = trusted ? flow + "; " + trusted : flow;
    const response = await call(codePath, "GET", undefined, { cookie });
    const html = await response.text();
    const setup = html.match(/aria-label="Authenticator setup key">([A-Z2-7 ]+)</)?.[1].replaceAll(" ", "");
    if (setup) keys.set(transaction.who.id, Buffer.from(Array.from(setup, char => letters.indexOf(char)
      .toString(2).padStart(5, "0")).join("").match(/[01]{8}/g).map(value => parseInt(value, 2))));
    return { status: response.status, html, cookie, who: transaction.who, back: returned(html) };
  }
  // The person types a code there. Every code is accepted once, so the counter
  // is set back instead of waiting for the next one.
  async function enter(page, { code, trust = false } = {}) {
    store.run("UPDATE account_authenticators SET last_counter=0 WHERE id=?", page.who.id);
    const response = await call(codePath, "POST", new URLSearchParams({ csrf: page.html.match(/name="csrf" value="([^"]+)"/)[1],
      code: code ?? authenticatorCode(keys.get(page.who.id), Math.floor(Date.now() / 30000)),
      ...(trust ? { trustBrowser: "yes" } : {}) }).toString(), { cookie: page.cookie, origin });
    const html = await response.text();
    return { status: response.status, html, back: returned(html),
      trusted: cookiePair(response.headers.getSetCookie().find(value => value.startsWith("__Host-onesa-trusted-browser="))) };
  }
  // A whole sign-in in one browser, with a code. Returns the tokens' claims.
  async function signIn(at, options) {
    const transaction = await begin(at);
    assert.ok(transaction.address, "the code page opens");
    const page = await enter(await openPage(transaction), options);
    assert.equal(page.status, 200);
    const done = await transaction.finish(page.back.receipt);
    assert.deepEqual(done.denials, []);
    return { ...done, trusted: page.trusted };
  }
  const renew = at => run("onExecutePostLogin", event({ protocol: "oauth2-refresh-token", ...at }));
  return { store, call, requests, logs, keys, person, begin, open: openPage, enter, signIn, renew };
}
