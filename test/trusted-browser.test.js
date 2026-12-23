import test from "node:test";
import assert from "node:assert/strict";
import { openStore, digest, platformGrant } from "../src/store.js";
import { createApp, browserLabel } from "../src/web.js";
import { accountAuthenticator, authenticatorCode } from "../src/authenticator.js";
import policy from "../auth0/post-login.cjs";

const origin = "https://account.onesa.test";
const issuer = "https://auth.onesa.test/";
const policyKey = "isolated-test-policy-key";
const authenticatorKey = Buffer.alloc(32, 7);
const portal = "https://api.portal.onesa.test";
const pasofi = "https://api.pasofi.onesa.test";
const step = "/account/pasofi-authenticator";
const day = 86400000;
const chromeOnMac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const firefoxOnWindows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0";
const trustedCookie = response => response.headers.getSetCookie().find(value => value.startsWith("__Host-onesa-trusted-browser="));
const cookiePair = value => value.split(";")[0];

// A Company Portal administrator (not a platform administrator) who set up the
// authenticator during a product sign-in.
async function fixture(t, { subject = "auth0|portal-admin", store = openStore(":memory:") } = {}) {
  if (!t.trustedStoreClosed) { t.after(() => store.db.close()); t.trustedStoreClosed = true; }
  const account = store.register(issuer, subject, subject.split("|")[1] + "@onesa.test", "", "user");
  store.change("bootstrap", account.id, 1, { kind: "status", status: "active" });
  store.change("bootstrap", account.id, 2, { kind: "grant", product: "portal", role: "administrator", status: "active" });
  const env = {
    origin, issuer, clientId: "account-client", policyKey, authenticatorKey,
    resources: new Map([
      [portal, { product: "portal", clients: ["intranet"] }],
      [pasofi, { product: "pasofi", clients: ["pasofi-web"] }],
      ["https://api.platform.onesa.test", { product: "drone", clients: ["drone-web"], platformAdmin: true }],
    ]),
  };
  const provider = {
    authorize: async params => issuer + "authorize?" + new URLSearchParams(params),
    redeem: async () => ({ iss: issuer, sub: subject, email: account.email, email_verified: true }),
  };
  const app = createApp(store, env, provider);
  const call = (path, method = "GET", body, headers = {}) =>
    app(new Request(origin + path, { method, headers, ...(body === undefined ? {} : { body }) }));
  const csrfOf = html => html.match(/name="csrf" value="([^"]+)"/)[1];
  const service = (phase, values) => call("/internal/pasofi-authenticator/" + phase, "POST", JSON.stringify({
    subject, clientId: "intranet", audience: portal, continuation: "state", ...values,
  }), { authorization: "Bearer " + policyKey, "content-type": "application/json" });
  let flows = 0;
  // Auth0 sends the browser to the code step; `trusted` is the browser's
  // trusted-browser cookie, if it has one.
  async function challenge({ trust = "sign-in", trusted = "", values = {} } = {}) {
    const state = subject.replace(/\W/g, "-") + "-state-from-the-provider-" + String(++flows).padStart(4, "0");
    const started = await service("start", { allowEnrollment: true, ...(trust ? { trust } : {}), ...values });
    assert.equal(started.status, 200);
    const { ticket } = await started.json();
    const bound = await call(step + "?" + new URLSearchParams({ ticket, state }));
    const flow = cookiePair(bound.headers.getSetCookie()[0]);
    const cookie = trusted ? flow + "; " + trusted : flow;
    const shown = await call(step, "GET", undefined, { cookie, "user-agent": chromeOnMac });
    return { state, cookie, shown, html: await shown.text(), finish: () => service("finish", { state, ...values }) };
  }
  // Each test sign-in is a later code interval, without waiting for one.
  const code = () => {
    store.run("UPDATE account_authenticators SET last_counter=0 WHERE id=?", account.id);
    return authenticatorCode(key, Math.floor(Date.now() / 30000));
  };
  const enter = (flow, fields = {}, agent = chromeOnMac) => call(step, "POST",
    new URLSearchParams({ csrf: csrfOf(flow.html), code: code(), ...fields }), { cookie: flow.cookie, origin, "user-agent": agent });

  // First setup: the code page shows the key.
  const setup = await challenge();
  const secret = new URL(setup.html.match(/href="(otpauth:[^"]+)"/)[1].replaceAll("&amp;", "&")).searchParams.get("secret");
  const bytes = []; let bits = 0, value = 0;
  for (const c of secret) {
    value = (value << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c); bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((value >> bits) & 255); }
  }
  const key = Buffer.from(bytes);
  // A first setup never offers trust, even when asked.
  assert.doesNotMatch(setup.html, /Trust this browser/);
  const first = await enter(setup, { trustBrowser: "yes" });
  assert.equal(first.status, 200);
  assert.equal(trustedCookie(first), undefined);
  assert.equal((await setup.finish()).status, 200);

  // Ticks the box after a code; returns the browser's trusted-browser cookie.
  async function trustThisBrowser(agent = chromeOnMac, existing = "") {
    const flow = await challenge({ trusted: existing });
    assert.match(flow.html, /Trust this browser for 30 days/);
    const verified = await enter(flow, { trustBrowser: "yes" }, agent);
    assert.equal(verified.status, 200);
    assert.equal((await flow.finish()).status, 200);
    return cookiePair(trustedCookie(verified));
  }
  // True when the next ordinary sign-in in that browser skips the code.
  async function skipsCode(trusted, options = {}) {
    const flow = await challenge({ trusted, ...options });
    const skipped = !/name="code"/.test(flow.html);
    if (skipped) assert.equal((await flow.finish()).status, 200);
    return skipped;
  }
  async function signIn() {
    const start = await call("/login");
    const flowState = new URL(start.headers.get("location")).searchParams.get("state");
    const done = await call("/callback?code=fixture&state=" + flowState, "GET", undefined,
      { cookie: cookiePair(start.headers.getSetCookie()[0]) });
    return cookiePair(done.headers.getSetCookie().find(v => v.startsWith("__Host-onesa-session=")));
  }
  return { store, account, call, csrfOf, service, challenge, enter, code, trustThisBrowser, skipsCode, signIn };
}

test("a ticked box trusts this browser for 30 days with a hashed, bound, HttpOnly cookie", async t => {
  const f = await fixture(t);
  const flow = await f.challenge();
  assert.match(flow.html, /<input type="checkbox" name="trustBrowser" value="yes"><span>Trust this browser for 30 days<\/span>/);
  assert.match(flow.html, /Don’t tick this on a shared computer\./);
  assert.doesNotMatch(flow.html, /type="checkbox" name="trustBrowser" value="yes" checked/);
  const before = Date.now();
  const verified = await f.enter(flow, { trustBrowser: "yes" });
  assert.equal(verified.status, 200);
  assert.match(await verified.text(), /this browser is trusted for 30 days/);
  const set = trustedCookie(verified);
  assert.match(set, /^__Host-onesa-trusted-browser=[\w-]{43}; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=2592000$/);
  assert.doesNotMatch(set, /Domain=/i);
  const token = cookiePair(set).split("=")[1];
  const proof = await (await flow.finish()).json();
  assert.ok(proof.mfaTime >= Math.floor(before / 1000));

  // Only a hash of the token is stored, bound to the account and authenticator.
  const rows = f.store.all("SELECT * FROM trusted_browsers");
  assert.equal(rows.length, 1);
  assert.equal(rows[0].token_hash, digest(token));
  assert.ok(!JSON.stringify(rows).includes(token));
  assert.equal(rows[0].id, f.account.id);
  assert.equal(rows[0].label, "Chrome on Mac");
  assert.equal(rows[0].expires - rows[0].created_at, 30 * day);
  const ciphertext = f.store.one("SELECT ciphertext FROM account_authenticators WHERE id=?", f.account.id).ciphertext;
  assert.notEqual(rows[0].authenticator_hash, ciphertext);
  assert.equal(rows[0].last_used_at, null);
  assert.ok(f.store.one("SELECT 1 FROM audit WHERE action='trusted-browser-added' AND target=?", f.account.id));

  // The next ordinary sign-in in this browser needs no code.
  const next = await f.challenge({ trusted: cookiePair(set) });
  assert.equal(next.shown.status, 200);
  assert.doesNotMatch(next.html, /name="code"/);
  assert.match(next.html, /You trusted this browser, so you don’t need a code\. Taking you back to Company Portal\./);
  const continuation = new URL("/continue?state=" + next.state, issuer).href;
  assert.ok(next.html.includes('<meta http-equiv="refresh" content="0;url=' + continuation + '">'));
  assert.match(next.shown.headers.getSetCookie().join("\n"), /__Host-onesa-pasofi-authenticator=; [^\n]*Max-Age=0/);
  const trustedProof = await (await next.finish()).json();
  assert.ok(Number.isSafeInteger(trustedProof.mfaTime) && trustedProof.mfaTime <= Math.floor(Date.now() / 1000));
  assert.ok(f.store.one("SELECT last_used_at FROM trusted_browsers").last_used_at >= before);
  // The flow is single use: finishing it again fails.
  assert.equal((await next.finish()).status, 403);
  // Without the cookie, or with a made-up token, the code is asked for.
  assert.equal(await f.skipsCode(""), false);
  assert.equal(await f.skipsCode("__Host-onesa-trusted-browser=" + "A".repeat(43)), false);
});

test("an unticked box, a backup code and a step-up never use trust; PasoFi staff may trust a browser", async t => {
  const f = await fixture(t);
  // Unticked: no cookie, no record.
  const plain = await f.challenge();
  const unticked = await f.enter(plain);
  assert.equal(unticked.status, 200);
  assert.equal(trustedCookie(unticked), undefined);
  assert.equal(f.store.one("SELECT count(*) AS n FROM trusted_browsers").n, 0);
  // A backup code (a lost phone) can't trust a browser.
  const [backup] = accountAuthenticator(f.store, authenticatorKey).createBackupCodes(f.account.id, Date.now());
  const recovery = await f.challenge();
  const usedBackup = await f.call(step, "POST", new URLSearchParams({ csrf: f.csrfOf(recovery.html), code: backup, trustBrowser: "yes" }),
    { cookie: recovery.cookie, origin });
  assert.equal(usedBackup.status, 200);
  assert.equal(trustedCookie(usedBackup), undefined);
  assert.equal(f.store.one("SELECT count(*) AS n FROM trusted_browsers").n, 0);

  const trusted = await f.trustThisBrowser();
  // A step-up (the Action sends no trust marker) always asks for a code and
  // never offers trust, even in a trusted browser.
  const stepUp = await f.challenge({ trust: null, trusted });
  assert.match(stepUp.html, /name="code"/);
  assert.doesNotMatch(stepUp.html, /Trust this browser/);
  const forged = await f.challenge({ trust: "yes", trusted });
  assert.match(forged.html, /name="code"/);

  // A platform administrator may trust a browser too.
  f.store.run("INSERT INTO grants VALUES(?,?,'administrator','active')", f.account.id, platformGrant);
  const platform = await f.challenge({ trusted, values: { audience: "https://api.platform.onesa.test", clientId: "drone-web" } });
  assert.match(platform.html, /You trusted this browser, so you don’t need a code/);

  // Someone with no PasoFi administrator role is never offered trust there.
  const outsider = await f.challenge({ trusted, values: { audience: pasofi, clientId: "pasofi-web" } });
  assert.match(outsider.html, /name="code"/);
  assert.doesNotMatch(outsider.html, /Trust this browser/);
  // A PasoFi administrator is offered the box and skips the code once trusted.
  f.store.run("INSERT INTO grants VALUES(?,?,'administrator','active')", f.account.id, "pasofi");
  const admin = await f.challenge({ trusted, values: { audience: pasofi, clientId: "pasofi-web" } });
  assert.match(admin.html, /You trusted this browser, so you don’t need a code/);
  const offered = await f.challenge({ values: { audience: pasofi, clientId: "pasofi-web" } });
  assert.match(offered.html, /name="trustBrowser"/);
  assert.match(offered.html, /Don’t tick this on a shared computer/);
  // A role change still ends the trust. An agent is then offered the same
  // unticked box with the shared-computer warning, and a browser the agent
  // trusts skips the code on PasoFi.
  f.store.run("UPDATE grants SET role='agent' WHERE id=? AND product='pasofi'", f.account.id);
  assert.equal(f.store.one("SELECT count(*) AS n FROM trusted_browsers").n, 0);
  const again = await f.trustThisBrowser();
  const agentOffered = await f.challenge({ values: { audience: pasofi, clientId: "pasofi-web" } });
  assert.match(agentOffered.html, /<input type="checkbox" name="trustBrowser" value="yes"><span>Trust this browser for 30 days<\/span>/);
  assert.doesNotMatch(agentOffered.html, /name="trustBrowser" value="yes" checked/);
  assert.match(agentOffered.html, /Don’t tick this on a shared computer/);
  const agent = await f.challenge({ trusted: again, values: { audience: pasofi, clientId: "pasofi-web" } });
  assert.match(agent.html, /You trusted this browser, so you don’t need a code/);
  // The Portal sign-in in that browser still skips the code.
  assert.equal(await f.skipsCode(again), true);
  // Support staff are offered it too; moving to that role ends the agent's trust.
  f.store.run("UPDATE grants SET role='support' WHERE id=? AND product='pasofi'", f.account.id);
  assert.equal(f.store.one("SELECT count(*) AS n FROM trusted_browsers").n, 0);
  const support = await f.challenge({ values: { audience: pasofi, clientId: "pasofi-web" } });
  assert.match(support.html, /name="trustBrowser"/);
});

test("trust ends after 30 days and is bound to this account and its current authenticator", async t => {
  const f = await fixture(t);
  const trusted = await f.trustThisBrowser();
  assert.equal(await f.skipsCode(trusted), true);
  // Expired.
  f.store.run("UPDATE trusted_browsers SET expires=?", Date.now() - 1);
  assert.equal(await f.skipsCode(trusted), false);
  // Created in the future (clock trouble) never counts.
  f.store.run("UPDATE trusted_browsers SET expires=?, created_at=?", Date.now() + day, Date.now() + 60000);
  assert.equal(await f.skipsCode(trusted), false);
  f.store.run("UPDATE trusted_browsers SET created_at=?", Date.now() - 60000);
  assert.equal(await f.skipsCode(trusted), true);
  // Another authenticator binding.
  f.store.run("UPDATE trusted_browsers SET authenticator_hash='another-authenticator'");
  assert.equal(await f.skipsCode(trusted), false);

  // Another account's trusted browser cookie is no use here, and one cookie
  // keeps the trust of both accounts used in the browser.
  const other = await fixture(t, { subject: "auth0|second-admin", store: f.store });
  const both = await other.trustThisBrowser(chromeOnMac, trusted);
  assert.equal(both.split("=")[1].split(".").length, 2);
  f.store.run("DELETE FROM trusted_browsers WHERE id=?", f.account.id);
  assert.equal(await f.skipsCode(both), false);
  assert.equal(await other.skipsCode(both), true);
  const mine = await f.trustThisBrowser(chromeOnMac, both);
  assert.equal(await f.skipsCode(mine), true);
  assert.equal(await other.skipsCode(mine), true);
});

test("a password change, a new authenticator or lost access ends the trust", async t => {
  const f = await fixture(t);
  const count = () => f.store.one("SELECT count(*) AS n FROM trusted_browsers WHERE id=?", f.account.id).n;
  let trusted = await f.trustThisBrowser();
  // A password changed before the trust began changes nothing.
  assert.equal(await f.skipsCode(trusted, { values: { passwordChangedAt: Date.now() - day } }), true);
  // A password changed since then ends it (Auth0's last_password_reset).
  assert.equal(await f.skipsCode(trusted, { values: { passwordChangedAt: Date.now() + 1000 } }), false);
  assert.equal(count(), 0);
  const removal = f.store.one("SELECT detail FROM audit WHERE action='trusted-browsers-removed' AND target=?", f.account.id);
  assert.deepEqual(JSON.parse(removal.detail), { reason: "password-changed", count: 1 });

  // The authenticator is replaced.
  trusted = await f.trustThisBrowser();
  const { ciphertext } = f.store.one("SELECT ciphertext FROM account_authenticators WHERE id=?", f.account.id);
  f.store.run("UPDATE account_authenticators SET last_counter=last_counter WHERE id=?", f.account.id);
  assert.equal(count(), 1, "using the authenticator keeps the trust");
  f.store.run("UPDATE account_authenticators SET ciphertext=? WHERE id=?", "replaced", f.account.id);
  f.store.run("UPDATE account_authenticators SET ciphertext=? WHERE id=?", ciphertext, f.account.id);
  assert.equal(count(), 0);
  assert.equal(await f.skipsCode(trusted), false);

  // A staff request, registration or administrator request is withdrawn.
  for (const action of ["product-staff-request", "shared-registration", "product-administrator-request"]) {
    trusted = await f.trustThisBrowser();
    // Retention re-records current state; that changes nothing.
    f.store.audit("retention", action, f.account.id, { product: "pasofi", status: "revoked" });
    assert.equal(count(), 1);
    f.store.audit("operator:test", action, f.account.id, { product: "pasofi", status: "revoked" });
    assert.equal(count(), 0, action);
  }
  // A product administrator role is removed.
  trusted = await f.trustThisBrowser();
  f.store.run("INSERT INTO product_administrators(id,product,status) VALUES(?,?,'active')", f.account.id, "factory");
  assert.equal(count(), 1);
  f.store.run("UPDATE product_administrators SET status='revoked' WHERE id=?", f.account.id);
  assert.equal(count(), 0);
  // A grant's role is lowered.
  trusted = await f.trustThisBrowser();
  f.store.run("INSERT INTO grants VALUES(?,?,'viewer','active')", f.account.id, "security");
  f.store.run("UPDATE grants SET role='owner' WHERE id=? AND product='security'", f.account.id);
  assert.equal(count(), 0);
  // The Portal grant is revoked: no sign-in at all, and no trust left.
  trusted = await f.trustThisBrowser();
  const revision = f.store.one("SELECT revision FROM accounts WHERE id=?", f.account.id).revision;
  f.store.change("bootstrap", f.account.id, revision, { kind: "grant", product: "portal", role: "administrator", status: "revoked" });
  assert.equal(count(), 0);
  assert.equal((await f.service("start", { trust: "sign-in" })).status, 403);
  // Restored access starts again without the old trust.
  f.store.change("bootstrap", f.account.id, revision + 1, { kind: "grant", product: "portal", role: "administrator", status: "active" });
  assert.equal(await f.skipsCode(trusted), false);

  // An administrator resets the authenticator.
  trusted = await f.trustThisBrowser();
  const reviewer = f.store.register(issuer, "auth0|reviewer", "reviewer@onesa.test");
  f.store.resetAuthenticator(reviewer.id, f.account.id, f.store.one("SELECT revision FROM accounts WHERE id=?", f.account.id).revision);
  assert.equal(count(), 0);
});

test("a suspended account loses its trusted browsers", async t => {
  const f = await fixture(t);
  await f.trustThisBrowser();
  const revision = f.store.one("SELECT revision FROM accounts WHERE id=?", f.account.id).revision;
  f.store.change("bootstrap", f.account.id, revision, { kind: "status", status: "suspended" });
  assert.equal(f.store.one("SELECT count(*) AS n FROM trusted_browsers").n, 0);
});

test("the account page lists trusted browsers; removing one or signing out everywhere ends the trust", async t => {
  const f = await fixture(t);
  const laptop = await f.trustThisBrowser(chromeOnMac);
  const desktop = await f.trustThisBrowser(firefoxOnWindows);
  const session = await f.signIn();
  const elsewhere = await f.signIn();
  const page = await (await f.call("/account", "GET", undefined, { cookie: session + "; " + laptop })).text();
  assert.match(page, /<h3>Trusted browsers<\/h3>/);
  assert.match(page, /<strong>Chrome on Mac<\/strong> \(this browser\)/);
  assert.match(page, /<strong>Firefox on Windows<\/strong><br>/);
  assert.match(page, /Trusted \d{1,2} \w+ \d{4} · until \d{1,2} \w+ \d{4}/);
  assert.match(page, /<h3>Sign out everywhere<\/h3>/);
  const csrf = f.csrfOf(page);
  const ref = f.store.one("SELECT ref FROM trusted_browsers WHERE label='Chrome on Mac'").ref;

  // Removing needs the account's own form.
  const remove = new URLSearchParams({ csrf, browser: ref });
  assert.equal((await f.call("/account/trusted-browsers/remove", "POST", remove, { cookie: session + "; " + laptop, origin: "https://elsewhere.test" })).status, 403);
  const removed = await f.call("/account/trusted-browsers/remove", "POST", remove, { cookie: session + "; " + laptop, origin });
  assert.equal(removed.status, 303);
  assert.equal(removed.headers.get("location"), "/account#trusted-browsers");
  assert.match(trustedCookie(removed), /^__Host-onesa-trusted-browser=; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=0$/);
  assert.equal(f.store.one("SELECT count(*) AS n FROM trusted_browsers").n, 1);
  assert.ok(f.store.one("SELECT 1 FROM audit WHERE action='trusted-browser-removed' AND target=?", f.account.id));
  assert.equal(await f.skipsCode(laptop), false);
  assert.equal(await f.skipsCode(desktop), true);

  // Sign out everywhere: every Account session, remembered code and trusted browser goes.
  f.store.run("INSERT INTO staff_factor_sessions VALUES(?,?,?)", digest("auth0-session:somewhere"), f.account.id, Date.now());
  const everywhere = await f.call("/account/sign-out-everywhere", "POST", new URLSearchParams({ csrf }), { cookie: session + "; " + desktop, origin });
  assert.ok([200, 303].includes(everywhere.status));
  const cookies = everywhere.headers.getSetCookie().join("\n");
  assert.match(cookies, /__Host-onesa-session=; [^\n]*Max-Age=0/);
  assert.match(cookies, /__Host-onesa-trusted-browser=; [^\n]*Max-Age=0/);
  for (const table of ["sessions", "staff_factor_sessions", "trusted_browsers"])
    assert.equal(f.store.one(`SELECT count(*) AS n FROM ${table} WHERE id=?`, f.account.id).n, 0, table);
  const audit = f.store.one("SELECT detail FROM audit WHERE action='signed-out-everywhere' AND target=?", f.account.id);
  assert.deepEqual(JSON.parse(audit.detail), { sessions: 2, trustedBrowsers: 1 });
  assert.match(await (await f.call("/account", "GET", undefined, { cookie: elsewhere })).text(), /One account, all of Onesa/);
  assert.equal(await f.skipsCode(desktop), false);
});

test("browser labels name the browser and system only", () => {
  assert.equal(browserLabel(chromeOnMac), "Chrome on Mac");
  assert.equal(browserLabel(firefoxOnWindows), "Firefox on Windows");
  assert.equal(browserLabel("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"), "Safari on iPhone");
  assert.equal(browserLabel("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"), "Edge on Windows");
  assert.equal(browserLabel("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"), "Chrome on Android");
  assert.equal(browserLabel(undefined), "A browser");
});

// The Action decides only whether a sign-in is ordinary; Identity decides trust.
function actionFixture({ product, acr = [], prompt = [], query = {}, platform = false, passwordReset } = {}) {
  const claims = {}, denials = [], redirects = [];
  const transaction = { protocol: "oidc-basic-profile", prompt, acr_values: acr, metadata: {} };
  const event = {
    transaction, request: { query },
    user: { user_id: "auth0|test", email_verified: true, ...(passwordReset ? { last_password_reset: passwordReset } : {}) },
    client: { client_id: "intranet" }, resource_server: { identifier: portal }, session: { id: "auth0-session-of-the-laptop" },
    secrets: { POLICY_ORIGIN: "https://identity.onesa.test", POLICY_URL: "https://identity.onesa.test/internal/decision", POLICY_KEY: "fixture" },
    authentication: { methods: [{ name: "pwd", timestamp: new Date().toISOString() }] },
  };
  const api = {
    access: { deny: reason => denials.push(reason) },
    transaction: { setMetadata: (name, value) => { transaction.metadata[name] = value; } },
    accessToken: { setCustomClaim: (key, value) => { claims[key] = value; } },
    idToken: { setCustomClaim: () => {} },
    redirect: { canRedirect: () => true, sendUserTo: (to, params) => redirects.push([to, params]) },
  };
  const decision = { user_id: "28994d67-999a-4a13-886b-9fafb2d54fc2", product, roles: ["administrator"], require_mfa: true,
    ...(platform ? { platform_administrator: true } : {}) };
  return { event, api, claims, denials, redirects, decision };
}

test("the Action marks only ordinary sign-ins as trustable and passes the password change time", async t => {
  const mfa = "http://schemas.openid.net/pape/policies/2007/06/multi-factor";
  const operation = "urn:onesa:authentication:operation-mfa";
  let decision, started;
  t.mock.method(globalThis, "fetch", async (url, options) => {
    const path = new URL(url).pathname;
    if (path === "/internal/decision") return Response.json(decision);
    started = JSON.parse(options.body);
    return Response.json({ ticket: "T".repeat(43) });
  });
  const run = async options => {
    const f = actionFixture(options);
    decision = f.decision;
    started = undefined;
    await policy.onExecutePostLogin(f.event, f.api);
    assert.deepEqual(f.denials, []);
    assert.equal(f.redirects.length, 1);
    return started;
  };
  // Ordinary sign-ins: no ACR, Portal's own multi-factor ACR, or PasoFi Staff's
  // multi-factor ACR with its usual five-minute password (max_age=300).
  // Identity decides who may trust (on PasoFi, administrators only).
  assert.equal((await run({ product: "internal-documents" })).trust, "sign-in");
  assert.equal((await run({ product: "factory" })).trust, "sign-in");
  assert.equal((await run({ product: "portal", acr: [mfa] })).trust, "sign-in");
  assert.equal((await run({ product: "portal", acr: [mfa], platform: true })).trust, "sign-in");
  assert.equal((await run({ product: "pasofi", acr: [mfa], query: { max_age: "300" } })).trust, "sign-in");
  // Internal Documents asks for the password again after a sign-out. That is
  // its ordinary sign-in, whether Auth0 reports the prompt or only the query.
  assert.equal((await run({ product: "internal-documents", prompt: ["login"], query: { prompt: "login" } })).trust, "sign-in");
  assert.equal((await run({ product: "internal-documents", query: { prompt: "login" }, platform: true })).trust, "sign-in");
  // Step-ups: no trust.
  for (const options of [
    { product: "portal", acr: [mfa, operation], prompt: ["login"], query: { max_age: "0" } },
    { product: "portal", acr: [mfa], prompt: ["login"] },
    { product: "security", acr: [mfa] },
    { product: "robot", acr: ["urn:onesa:mfa"] },
    { product: "internal-documents", query: { prompt: "login", max_age: "0" } },
    { product: "internal-documents", acr: [mfa], query: { prompt: "login" } },
    { product: "factory", query: { prompt: "login" } },
    { product: "engineering-documents", prompt: ["login"] },
    { product: "mobile", acr: [mfa], query: { max_age: "300" } },
    { product: "internal-documents", query: { max_age: "0" } },
    { product: "portal", acr: [mfa], query: { max_age: "300" } },
    { product: "pasofi", acr: [mfa], prompt: ["login"], query: { max_age: "0" } },
    { product: "pasofi", acr: [mfa], query: { max_age: "0" } },
    { product: "pasofi", acr: [mfa], query: { max_age: "3600" } },
    { product: "pasofi", acr: [mfa, operation], query: { max_age: "300" } },
  ]) assert.equal((await run(options)).trust, undefined, JSON.stringify(options));
  // Auth0's last_password_reset reaches Identity as milliseconds.
  const changed = "2026-12-10T08:15:30.000Z";
  assert.equal((await run({ product: "portal", acr: [mfa], passwordReset: changed })).passwordChangedAt, Date.parse(changed));
  assert.equal((await run({ product: "portal", acr: [mfa] })).passwordChangedAt, undefined);
  assert.equal((await run({ product: "portal", acr: [mfa], passwordReset: "not a date" })).passwordChangedAt, undefined);
});
