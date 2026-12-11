import test from "node:test";
import assert from "node:assert/strict";
import { openStore } from "../src/store.js";
import { createApp } from "../src/web.js";
import { authenticatorCode } from "../src/authenticator.js";

const origin = "https://account.onesa.test";
const issuer = "https://auth.onesa.test/";
const policyKey = "isolated-test-policy-key";
const codePattern = /<li><code>([A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5})<\/code><\/li>/g;

// A Company Portal administrator who sets up the authenticator through the
// product sign-in, then signs in to the Account site.
async function fixture(t) {
  const store = openStore(":memory:");
  t.after(() => store.db.close());
  const account = store.register(issuer, "auth0|member", "member@onesa.test", "", "user");
  store.change("bootstrap", account.id, 1, { kind: "status", status: "active" });
  store.change("bootstrap", account.id, 2, { kind: "grant", product: "portal", role: "administrator", status: "active" });
  const env = {
    origin, issuer, clientId: "account-client", policyKey, authenticatorKey: Buffer.alloc(32, 7),
    resources: new Map([["https://api.portal.onesa.test", { product: "portal", clients: ["intranet"] }]]),
  };
  const provider = {
    authorize: async params => issuer + "authorize?" + new URLSearchParams(params),
    redeem: async () => ({ iss: issuer, sub: "auth0|member", email: "member@onesa.test", email_verified: true }),
  };
  const app = createApp(store, env, provider);
  const call = (path, method = "GET", body, headers = {}) =>
    app(new Request(origin + path, { method, headers, ...(body === undefined ? {} : { body }) }));
  const csrfOf = html => html.match(/name="csrf" value="([^"]+)"/)[1];
  let state = 0;
  async function productChallenge() {
    const started = await call("/internal/pasofi-authenticator/start", "POST", JSON.stringify({
      subject: "auth0|member", clientId: "intranet", audience: "https://api.portal.onesa.test",
      continuation: "state", allowEnrollment: true,
    }), { authorization: "Bearer " + policyKey, "content-type": "application/json" });
    const { ticket } = await started.json();
    const bound = await call("/account/pasofi-authenticator?" + new URLSearchParams({
      ticket, state: "state-from-the-provider-" + String(++state).padStart(4, "0") }));
    const cookie = bound.headers.getSetCookie()[0].split(";")[0];
    return { cookie, html: await (await call("/account/pasofi-authenticator", "GET", undefined, { cookie })).text() };
  }
  const productCode = (challenge, code) => call("/account/pasofi-authenticator", "POST",
    new URLSearchParams({ csrf: csrfOf(challenge.html), code }), { cookie: challenge.cookie, origin });

  // Set up the authenticator; keep its key to compute codes.
  const setup = await productChallenge();
  const secret = new URL(setup.html.match(/href="(otpauth:[^"]+)"/)[1].replaceAll("&amp;", "&")).searchParams.get("secret");
  const bytes = []; let bits = 0, value = 0;
  for (const c of secret) {
    value = (value << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c); bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((value >> bits) & 255); }
  }
  const key = Buffer.from(bytes);
  const counter = Math.floor(Date.now() / 30000);
  assert.equal((await productCode(setup, authenticatorCode(key, counter))).status, 200);

  async function signIn() {
    const start = await call("/login");
    const flowState = new URL(start.headers.get("location")).searchParams.get("state");
    const done = await call("/callback?code=fixture&state=" + flowState, "GET", undefined,
      { cookie: start.headers.getSetCookie()[0].split(";")[0] });
    return done.headers.getSetCookie().find(v => v.startsWith("__Host-onesa-session=")).split(";")[0];
  }
  // /verify-factor → the Account code page → back to `path` with a fresh session.
  async function verifyThenOpen(cookie, path, code) {
    const started = await call("/verify-factor?return=" + encodeURIComponent(path), "GET", undefined, { cookie });
    assert.equal(started.headers.get("location"), "/account/authenticator");
    const flow = started.headers.getSetCookie()[0].split(";")[0];
    const both = cookie + "; " + flow;
    const page = await (await call("/account/authenticator", "GET", undefined, { cookie: both })).text();
    const done = await call("/account/authenticator", "POST", new URLSearchParams({ csrf: csrfOf(page), code }),
      { cookie: both, origin });
    return { done, page, cookie: done.headers.getSetCookie().find(v => v.startsWith("__Host-onesa-session="))?.split(";")[0] };
  }
  async function createCodes(cookie) {
    const form = await (await call("/account/backup-codes", "GET", undefined, { cookie })).text();
    const created = await call("/account/backup-codes", "POST", new URLSearchParams({ csrf: csrfOf(form) }), { cookie, origin });
    assert.equal(created.status, 200);
    return { html: await created.text(), form };
  }
  return { store, account, call, csrfOf, key, counter, signIn, verifyThenOpen, createCodes, productChallenge, productCode };
}

test("backup codes need a fresh authenticator code, are shown once and stored only as keyed hashes", async t => {
  const f = await fixture(t);
  const stale = await f.signIn();
  const account = await (await f.call("/account", "GET", undefined, { cookie: stale })).text();
  assert.match(account, /<h3>Backup codes<\/h3><p class="muted">Create backup codes so you can still sign in if you lose your phone\.<\/p>/);
  assert.match(account, /href="\/account\/backup-codes">Create backup codes</);

  const ask = await f.call("/account/backup-codes", "GET", undefined, { cookie: stale });
  assert.equal(ask.status, 403);
  assert.match(await ask.text(), /href="\/verify-factor\?return=%2Faccount%2Fbackup-codes">Enter an authenticator code/);
  assert.equal((await f.call("/account/backup-codes", "POST", new URLSearchParams({ csrf: "x" }), { cookie: stale, origin })).status, 403);

  const verified = await f.verifyThenOpen(stale, "/account/backup-codes", authenticatorCode(f.key, f.counter + 1));
  assert.match(verified.page, /<summary>Use a backup code instead<\/summary>/);
  assert.equal(verified.done.headers.get("location"), "/account/backup-codes");
  const cookie = verified.cookie;
  const form = await (await f.call("/account/backup-codes", "GET", undefined, { cookie })).text();
  assert.match(form, /<button class="primary">Create backup codes<\/button>/);
  assert.equal((await f.call("/account/backup-codes", "POST", new URLSearchParams({ csrf: f.csrfOf(form) }),
    { cookie, origin: "https://elsewhere.test" })).status, 403);
  assert.equal(f.store.one("SELECT count(*) AS n FROM account_backup_codes").n, 0);

  const { html } = await f.createCodes(cookie);
  const codes = [...html.matchAll(codePattern)].map(match => match[1]);
  assert.equal(codes.length, 10);
  assert.equal(new Set(codes).size, 10);
  assert.match(html, /This is the only time they’re shown/);
  const rows = f.store.all("SELECT * FROM account_backup_codes WHERE id=?", f.account.id);
  assert.equal(rows.length, 10);
  for (const row of rows) {
    assert.match(row.code_hash, /^[\w-]{43}$/);
    assert.ok(codes.every(code => !row.code_hash.includes(code.replace("-", ""))));
    assert.equal(row.used_at, null);
  }
  const created = JSON.parse(f.store.one("SELECT detail FROM audit WHERE action='backup-codes-created'").detail);
  assert.deepEqual(created, { count: 10, replaced: 0 });
  assert.doesNotMatch(JSON.stringify(f.store.all("SELECT * FROM audit")), new RegExp(codes[0]));
  assert.match(await (await f.call("/account", "GET", undefined, { cookie })).text(), /10 unused\./);
});

test("a backup code signs in once in place of a 6-digit code, and new codes cancel the old ones", async t => {
  const f = await fixture(t);
  const verified = await f.verifyThenOpen(await f.signIn(), "/account/backup-codes", authenticatorCode(f.key, f.counter + 1));
  const codes = [...(await f.createCodes(verified.cookie)).html.matchAll(codePattern)].map(match => match[1]);
  const counterBefore = f.store.one("SELECT last_counter FROM account_authenticators WHERE id=?", f.account.id).last_counter;

  // Product sign-in: lower case and without the dash still works.
  const challenge = await f.productChallenge();
  assert.match(challenge.html, /<summary>Use a backup code instead<\/summary>/);
  assert.match(challenge.html, /If you saved backup codes, use one of them instead/);
  const used = await f.productCode(challenge, codes[0].replace("-", "").toLowerCase());
  assert.equal(used.status, 200);
  assert.match(await used.text(), /Returning to Company Portal/);
  assert.equal(f.store.one("SELECT last_counter FROM account_authenticators WHERE id=?", f.account.id).last_counter, counterBefore);
  assert.deepEqual(JSON.parse(f.store.one("SELECT detail FROM audit WHERE action='backup-code-used'").detail), { remaining: 9 });

  // The same code again is refused, and counts as a wrong code.
  const again = await f.productCode(await f.productChallenge(), codes[0]);
  assert.equal(again.status, 400);
  assert.match(await again.text(), /That backup code didn’t work/);
  assert.equal(f.store.one("SELECT failures FROM account_authenticator_limits WHERE id=?", f.account.id).failures, 1);

  // Account code page, with spaces; then new codes replace the rest.
  const account = await f.verifyThenOpen(verified.cookie, "/account/backup-codes", " " + codes[1].replace("-", " ") + " ");
  assert.equal(account.done.headers.get("location"), "/account/backup-codes");
  assert.equal(f.store.one("SELECT count(*) AS n FROM account_authenticator_limits WHERE id=?", f.account.id).n, 0);
  assert.match(await (await f.call("/account/backup-codes", "GET", undefined, { cookie: account.cookie })).text(),
    /You have 8 unused codes\. New codes replace them[\s\S]*Create new backup codes/);
  const fresh = [...(await f.createCodes(account.cookie)).html.matchAll(codePattern)].map(match => match[1]);
  assert.equal(fresh.length, 10);
  assert.deepEqual(JSON.parse(f.store.one("SELECT detail FROM audit WHERE action='backup-codes-created' ORDER BY seq DESC LIMIT 1").detail),
    { count: 10, replaced: 10 });
  assert.equal((await f.productCode(await f.productChallenge(), codes[2])).status, 400);
  assert.equal((await f.productCode(await f.productChallenge(), fresh[0])).status, 200);
  assert.ok(f.store.verifyAuditChain().entries > 0);
});

test("wrong backup codes lock the code page like wrong 6-digit codes", async t => {
  const f = await fixture(t);
  const challenge = await f.productChallenge();
  for (let attempt = 0; attempt < 5; attempt++)
    assert.equal((await f.productCode(challenge, "ABCDE-FGHJK")).status, 400);
  const locked = await f.productCode(challenge, "ABCDE-FGHJK");
  assert.equal(locked.status, 429);
  assert.match(await locked.text(), /Too many wrong codes/);
});

test("backup codes need an authenticator, and an administrator's reset removes them", async t => {
  const f = await fixture(t);
  const verified = await f.verifyThenOpen(await f.signIn(), "/account/backup-codes", authenticatorCode(f.key, f.counter + 1));
  const codes = [...(await f.createCodes(verified.cookie)).html.matchAll(codePattern)].map(match => match[1]);
  const revision = f.store.one("SELECT revision FROM accounts WHERE id=?", f.account.id).revision;
  f.store.resetAuthenticator("another-administrator", f.account.id, revision);
  assert.equal(f.store.one("SELECT count(*) AS n FROM account_backup_codes WHERE id=?", f.account.id).n, 0);

  // While setting up a new authenticator, an old backup code doesn't count.
  const setup = await f.productChallenge();
  assert.match(setup.html, /otpauth:/);
  assert.doesNotMatch(setup.html, /Use a backup code instead/);
  assert.equal((await f.productCode(setup, codes[3])).status, 400);
  const cookie = await f.signIn();
  const page = await f.call("/account/backup-codes", "GET", undefined, { cookie });
  assert.equal(page.status, 409);
  assert.match(await page.text(), /Set up your authenticator first/);
  assert.doesNotMatch(await (await f.call("/account", "GET", undefined, { cookie })).text(), /<h3>Backup codes<\/h3>/);
});

const keyOf = html => {
  const secret = new URL(html.match(/href="(otpauth:[^"]+)"/)[1].replaceAll("&amp;", "&")).searchParams.get("secret");
  const bytes = []; let bits = 0, value = 0;
  for (const c of secret) {
    value = (value << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c); bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((value >> bits) & 255); }
  }
  return Buffer.from(bytes);
};

test("replacing the authenticator needs a code from the current app and a code from the new one", async t => {
  const f = await fixture(t);
  const stale = await f.signIn();
  const account = await (await f.call("/account", "GET", undefined, { cookie: stale })).text();
  assert.match(account, /href="\/account\/authenticator\/replace">Replace your authenticator</);
  const ask = await f.call("/account/authenticator/replace", "GET", undefined, { cookie: stale });
  assert.equal(ask.status, 403);
  assert.match(await ask.text(), /href="\/verify-factor\?return=%2Faccount%2Fauthenticator%2Freplace">Enter a code/);
  assert.equal((await f.call("/account/authenticator/replace", "POST", new URLSearchParams({ csrf: "x" }), { cookie: stale, origin })).status, 403);

  const verified = await f.verifyThenOpen(stale, "/account/authenticator/replace", authenticatorCode(f.key, f.counter + 1));
  assert.equal(verified.done.headers.get("location"), "/account/authenticator/replace");
  const cookie = verified.cookie;
  const form = await (await f.call("/account/authenticator/replace", "GET", undefined, { cookie })).text();
  assert.match(form, /<button class="primary">Set up a new authenticator<\/button>/);
  assert.equal((await f.call("/account/authenticator/replace", "POST", new URLSearchParams({ csrf: f.csrfOf(form) }),
    { cookie, origin: "https://elsewhere.test" })).status, 403);
  const started = await f.call("/account/authenticator/replace", "POST", new URLSearchParams({ csrf: f.csrfOf(form) }), { cookie, origin });
  assert.equal(started.headers.get("location"), "/account/authenticator");
  const both = cookie + "; " + started.headers.getSetCookie()[0].split(";")[0];
  const setup = await (await f.call("/account/authenticator", "GET", undefined, { cookie: both })).text();
  assert.match(setup, /<h1[^>]*>Set up your new authenticator<\/h1>/);
  assert.doesNotMatch(setup, /Use a backup code instead/);
  const newKey = keyOf(setup);
  assert.notDeepEqual(newKey, f.key);
  const stored = () => f.store.one("SELECT ciphertext FROM account_authenticators WHERE id=?", f.account.id).ciphertext;
  const before = stored();

  // A code from the current app does not confirm the new one, and nothing changes.
  const old = await f.call("/account/authenticator", "POST",
    new URLSearchParams({ csrf: f.csrfOf(setup), code: authenticatorCode(f.key, f.counter + 1) }), { cookie: both, origin });
  assert.equal(old.status, 400);
  assert.equal(stored(), before);
  const done = await f.call("/account/authenticator", "POST",
    new URLSearchParams({ csrf: f.csrfOf(setup), code: authenticatorCode(newKey, f.counter) }), { cookie: both, origin });
  assert.equal(done.status, 303);
  assert.equal(done.headers.get("location"), "/account#account-security");
  assert.notEqual(stored(), before);
  assert.ok(f.store.one("SELECT 1 FROM audit WHERE action='authenticator-replaced' AND target=?", f.account.id));

  // From now on only the new app's codes work.
  const fresh = await f.signIn();
  assert.equal((await f.verifyThenOpen(fresh, "/account/backup-codes", authenticatorCode(f.key, f.counter + 1))).done.status, 400);
  const confirmed = await f.verifyThenOpen(fresh, "/account/backup-codes", authenticatorCode(newKey, f.counter + 1));
  assert.equal(confirmed.done.headers.get("location"), "/account/backup-codes");
});
