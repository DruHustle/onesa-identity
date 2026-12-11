import test from "node:test";
import assert from "node:assert/strict";
import { openStore } from "../src/store.js";
import { createApp } from "../src/web.js";

const origin = "https://account.onesa.test";
const issuer = "https://auth.onesa.test/";
const tenant = "https://onesa-test.eu.auth0.com";

// One Account app with a member (Farmer customer) and an Identity
// administrator. The fake provider answers with whatever `who` names, so a
// test can sign in as either, and choose when the password was entered.
async function fixture(t, { verification, authenticatorKey = Buffer.alloc(32, 7) } = {}) {
  const store = openStore(":memory:");
  t.after(() => store.db.close());
  const member = store.register(issuer, "oidc|closure-member", "member@onesa.test", "", "user");
  store.change("bootstrap", member.id, 1, { kind: "status", status: "active" });
  store.change("bootstrap", member.id, 2, { kind: "grant", product: "farmer", role: "user", status: "active" });
  const admin = store.register(issuer, "oidc|closure-admin", "admin@onesa.test", "", "user");
  store.change("bootstrap", admin.id, 1, { kind: "status", status: "active" });
  store.change("bootstrap", admin.id, 2, { kind: "grant", product: "identity", role: "administrator", status: "active" });
  const env = {
    origin, issuer, clientId: "account-confidential-client",
    policyKey: "isolated-test-policy-key", authenticatorKey, verification,
    resources: new Map([["https://api.farmer.onesa.test", { product: "farmer", clients: ["farmer-web"] }]]),
  };
  const claims = { sub: "oidc|closure-member", email: "member@onesa.test", mfa: Date.now(), authTime: undefined };
  const authorizations = [];
  const provider = {
    authorize: async params => {
      authorizations.push(params);
      return issuer + "authorize?" + new URLSearchParams(params);
    },
    redeem: async () => ({
      iss: issuer, sub: claims.sub, email: claims.email, email_verified: true,
      ...(claims.mfa ? { "https://onesa.eu/claims/mfa_time": Math.floor(claims.mfa / 1000) } : {}),
      ...(claims.authTime ? { auth_time: Math.floor(claims.authTime / 1000) } : {}),
    }),
  };
  const app = createApp(store, env, provider);
  const call = (path, method = "GET", body, headers = {}) =>
    app(new Request(origin + path, { method, headers, ...(body === undefined ? {} : { body }) }));
  // Follows a sign-in route through the fake provider; returns the session cookie.
  async function signIn(path, previous = "") {
    const start = await call(path, "GET", undefined, previous ? { cookie: previous } : {});
    const state = new URL(start.headers.get("location")).searchParams.get("state");
    const flow = start.headers.getSetCookie()[0].split(";")[0];
    const done = await call("/callback?code=fixture&state=" + state, "GET", undefined,
      { cookie: [flow, previous].filter(Boolean).join("; ") });
    assert.equal(done.status, 303);
    const session = done.headers.getSetCookie().find(value => value.startsWith("__Host-onesa-session="));
    return { cookie: session.split(";")[0], location: done.headers.get("location") };
  }
  const csrfOf = async (cookie, path = "/account") =>
    (await (await call(path, "GET", undefined, { cookie })).text()).match(/name="csrf" value="([^"]+)"/)[1];
  return { store, member, admin, call, signIn, csrfOf, claims, authorizations };
}

const remove = (f, cookie, csrf, fields = { confirm: "DELETE" }, headers = {}) =>
  f.call("/account/delete", "POST", new URLSearchParams({ csrf, ...fields }), { cookie, origin, ...headers });

test("the public deletion page explains the process without a sign-in, in the app's look", async t => {
  const f = await fixture(t);
  const open = await f.call("/delete-account");
  assert.equal(open.status, 200);
  const html = await open.text();
  assert.match(html, /<h1>Delete your Onesa account<\/h1>/);
  assert.match(html, /every other app by Onesa UG/);
  assert.match(html, /What is deleted/);
  assert.match(html, /What we keep/);
  assert.match(html, /within 30 days/);
  assert.match(html, /info@onesa\.eu/);
  assert.match(html, /href="\/login\?return=%2Faccount%2Fdelete">Sign in to delete your account/);
  assert.doesNotMatch(html, /PasoFi support/);
  assert.match(await (await f.call("/delete-account?product=pasofi")).text(), /PasoFi support \(WhatsApp or call/);

  // A product's "Delete account" link opens the public page, or the flow once signed in.
  assert.equal((await f.call("/account/closure")).headers.get("location"), "/delete-account");
  const { cookie, location } = await f.signIn("/login?return=%2Faccount%2Fdelete");
  assert.equal(location, "/account/delete");
  assert.equal((await f.call("/account/closure", "GET", undefined, { cookie })).headers.get("location"), "/account/delete");
  assert.match(await (await f.call("/account", "GET", undefined, { cookie })).text(),
    /<h2 id="account-closure">Delete your account<\/h2>[\s\S]*href="\/account\/delete"/);
  assert.equal(f.store.one("SELECT count(*) AS n FROM account_deletion_requests").n, 0);
});

test("with a recent authenticator check, one confirmation deletes the account and gives a reference", async t => {
  const f = await fixture(t);
  const { cookie } = await f.signIn("/login");
  const confirm = await (await f.call("/account/delete", "GET", undefined, { cookie })).text();
  assert.match(confirm, /You’ll lose access to:<\/p><ul><li>Onesa Farmer<\/li><\/ul>/);
  assert.match(confirm, /type="checkbox" name="confirm" value="DELETE" required/);
  const csrf = confirm.match(/name="csrf" value="([^"]+)"/)[1];

  assert.equal((await remove(f, cookie, csrf, undefined, { origin: "https://elsewhere.test" })).status, 403);
  assert.equal((await remove(f, cookie, "wrong")).status, 403);
  assert.equal((await remove(f, cookie, csrf, {})).status, 400);
  assert.equal(f.store.lookup(issuer, "oidc|closure-member").status, "active");

  const done = await remove(f, cookie, csrf);
  assert.equal(done.status, 200);
  const html = await done.text();
  const reference = html.match(/Reference <strong>(DEL-[A-Z2-9]{4}-[A-Z2-9]{4})<\/strong>/)[1];
  assert.match(html, /We finish deleting your data by <strong>\d{1,2} \w+ \d{4}<\/strong>/);
  assert.ok(done.headers.getSetCookie().some(x => x.startsWith("__Host-onesa-session=") && x.includes("Max-Age=0")));

  const request = f.store.one("SELECT * FROM account_deletion_requests WHERE id=?", f.member.id);
  assert.deepEqual([request.status, request.reference, request.method], ["requested", reference, "authenticator"]);
  assert.equal(f.store.lookup(issuer, "oidc|closure-member").status, "suspended");
  assert.equal(f.store.one("SELECT status FROM grants WHERE id=? AND product='farmer'", f.member.id).status, "revoked");
  assert.equal(f.store.one("SELECT count(*) AS n FROM sessions WHERE id=?", f.member.id).n, 0);
  assert.equal(f.store.one("SELECT count(*) AS n FROM account_deletion_outbox WHERE id=? AND status='pending'", f.member.id).n, 12);
  assert.equal(JSON.parse(f.store.one("SELECT detail FROM audit WHERE action='request-account-deletion' AND target=?", f.member.id).detail).reference, reference);
  const denied = await f.call("/internal/decision", "POST",
    JSON.stringify({ subject: "oidc|closure-member", audience: "https://api.farmer.onesa.test", client: "farmer-web" }),
    { authorization: "Bearer isolated-test-policy-key", "content-type": "application/json" });
  assert.equal(denied.status, 403);
  const again = f.store.requestDeletion(f.member.id);
  assert.deepEqual([again.repeated, again.reference], [true, reference]);
  assert.throws(() => f.store.change("bootstrap", f.member.id, f.store.lookup(issuer, "oidc|closure-member").revision,
    { kind: "status", status: "active" }), /Account closure pending/);
  assert.throws(() => f.store.register(issuer, "oidc|closure-member", "new-address@onesa.test"), /Account unavailable/);
});

test("without an authenticator, entering the password again confirms it's you; a stale sign-in doesn't", async t => {
  const f = await fixture(t);
  f.claims.mfa = undefined;
  const { cookie } = await f.signIn("/login");
  const ask = await (await f.call("/account/delete", "GET", undefined, { cookie })).text();
  assert.match(ask, /<h1>Confirm it’s you<\/h1>/);
  assert.match(ask, /href="\/confirm-sign-in\?return=%2Faccount%2Fdelete">Enter your password/);
  assert.doesNotMatch(ask, /authenticator code/);
  const csrf = await f.csrfOf(cookie);
  assert.equal((await remove(f, cookie, csrf)).status, 403);
  assert.equal(f.store.one("SELECT count(*) AS n FROM account_deletion_requests").n, 0);

  // Auth0 says the password was entered before this flow began: not enough.
  f.claims.authTime = Date.now() - 600000;
  const stale = await f.signIn("/confirm-sign-in?return=%2Faccount%2Fdelete", cookie);
  assert.deepEqual([f.authorizations.at(-1).prompt, f.authorizations.at(-1).max_age], ["login", "0"]);
  assert.equal(stale.location, "/account/delete");
  assert.match(await (await f.call("/account/delete", "GET", undefined, { cookie: stale.cookie })).text(), /Confirm it’s you/);

  f.claims.authTime = Date.now();
  const fresh = await f.signIn("/confirm-sign-in?return=%2Faccount%2Fdelete", stale.cookie);
  const confirm = await (await f.call("/account/delete", "GET", undefined, { cookie: fresh.cookie })).text();
  assert.match(confirm, /Delete my account/);
  const done = await remove(f, fresh.cookie, confirm.match(/name="csrf" value="([^"]+)"/)[1]);
  assert.equal(done.status, 200);
  assert.equal(f.store.one("SELECT method FROM account_deletion_requests WHERE id=?", f.member.id).method, "password");
});

test("an enrolled person confirms with an authenticator code, not a password", async t => {
  const f = await fixture(t);
  f.claims.mfa = undefined;
  const { cookie } = await f.signIn("/login");
  f.store.run("INSERT INTO account_authenticators VALUES(?,?,?,?)", f.member.id, "sealed", 0, Date.now());
  const ask = await (await f.call("/account/delete", "GET", undefined, { cookie })).text();
  assert.match(ask, /href="\/verify-factor\?return=%2Faccount%2Fdelete">Enter an authenticator code/);
  assert.doesNotMatch(ask, /confirm-sign-in/);
});

test("Identity administrators hand over administration before deleting their account", async t => {
  const f = await fixture(t);
  f.claims.sub = "oidc|closure-admin";
  f.claims.email = "admin@onesa.test";
  const { cookie } = await f.signIn("/login");
  const blocked = await f.call("/account/delete", "GET", undefined, { cookie });
  assert.equal(blocked.status, 409);
  assert.match(await blocked.text(), /Ask another administrator to take over/);
  assert.equal((await remove(f, cookie, await f.csrfOf(cookie))).status, 409);
  assert.equal(f.store.one("SELECT count(*) AS n FROM account_deletion_requests").n, 0);
});

test("administrators work through each step, remove the Auth0 user and finish the deletion", async t => {
  const calls = [];
  const realFetch = globalThis.fetch;
  let allowDelete = false;
  globalThis.fetch = async (url, options = {}) => {
    calls.push([String(url), options.method]);
    if (String(url) === tenant + "/oauth/token")
      return allowDelete
        ? Response.json({ access_token: "management-token-for-tests", token_type: "Bearer", scope: "delete:users" })
        : Response.json({ error: "access_denied" }, { status: 403 });
    return new Response(null, { status: 204 });
  };
  t.after(() => { globalThis.fetch = realFetch; });
  const f = await fixture(t, { verification: { origin: tenant, clientId: "verification-client", clientSecret: "test-secret" } });
  const reference = f.store.requestDeletion(f.member.id).reference;
  f.claims.sub = "oidc|closure-admin";
  f.claims.email = "admin@onesa.test";
  const { cookie } = await f.signIn("/login?return=%2Fadmin");
  const queue = await (await f.call("/admin", "GET", undefined, { cookie })).text();
  assert.match(queue, new RegExp('<section id="deletion-requests"><h2>Deletion requests</h2>[\\s\\S]*member@onesa\\.test[\\s\\S]*' + reference));
  assert.match(queue, /30 days left|29 days left/);
  assert.equal(queue.match(/name="target" value="/g).length, 12);
  assert.match(queue, /Remove Auth0 sign-in/);
  const csrf = queue.match(/name="csrf" value="([^"]+)"/)[1];
  const act = fields => f.call("/admin/change", "POST", new URLSearchParams({ csrf, id: f.member.id, ...fields }), { cookie, origin });

  // Auth0 refuses until the verification client may delete users.
  const refused = await act({ kind: "deletion-auth0" });
  assert.equal(refused.status, 502);
  assert.match(await refused.text(), /Delete the user in the Auth0 dashboard/);
  allowDelete = true;
  assert.equal((await act({ kind: "deletion-auth0" })).status, 303);
  assert.deepEqual(calls.at(-1), [tenant + "/api/v2/users/" + encodeURIComponent("oidc|closure-member"), "DELETE"]);
  assert.equal(f.store.one("SELECT status FROM account_deletion_outbox WHERE id=? AND target='auth0'", f.member.id).status, "completed");

  assert.equal((await act({ kind: "deletion-step", target: "farmer", status: "failed", receipt: "Farmer API timed out" })).status, 303);
  assert.equal((await act({ kind: "deletion-finish" })).status, 409);
  for (const { target } of f.store.all("SELECT target FROM account_deletion_outbox WHERE id=? AND status<>'completed'", f.member.id))
    assert.equal((await act({ kind: "deletion-step", target, status: "completed", receipt: "Removed" })).status, 303);
  assert.equal((await act({ kind: "deletion-step", target: "farmer", status: "completed" })).status, 409);
  assert.match(await (await f.call("/admin", "GET", undefined, { cookie })).text(), /Finish deletion/);
  assert.equal((await act({ kind: "deletion-finish" })).status, 303);

  const account = f.store.one("SELECT * FROM accounts WHERE id=?", f.member.id);
  assert.equal(account.email, "deleted-" + f.member.id + "@deleted.invalid");
  assert.equal(f.store.one("SELECT count(*) AS n FROM links WHERE id=?", f.member.id).n, 0);
  assert.equal(f.store.one("SELECT status FROM account_deletion_requests WHERE id=?", f.member.id).status, "reconciled");
  assert.equal(f.store.deletionQueue().length, 0);
  assert.equal(f.store.one("SELECT count(*) AS n FROM audit WHERE action='account-deletion-step' AND target=?", f.member.id).n, 13);
  assert.equal(f.store.one("SELECT count(*) AS n FROM audit WHERE action='complete-account-deletion' AND target=?", f.member.id).n, 1);
  assert.ok(f.store.verifyAuditChain().entries > 0);
  assert.doesNotMatch(await (await f.call("/admin", "GET", undefined, { cookie })).text(), /id="deletion-requests"/);
  // The same email can later start a new, unrelated account.
  assert.equal(f.store.register(issuer, "oidc|closure-member-again", "member@onesa.test", "", "user").status, "pending");
});

test("only Identity administrators can work deletion steps", async t => {
  const f = await fixture(t);
  f.store.requestDeletion(f.member.id);
  const productAdmin = f.store.register(issuer, "oidc|farmer-admin", "farmer-admin@onesa.test", "", "user");
  f.store.change("bootstrap", productAdmin.id, 1, { kind: "status", status: "active" });
  f.store.change("bootstrap", productAdmin.id, 2, { kind: "grant", product: "farmer", role: "administrator", status: "active" });
  f.claims.sub = "oidc|farmer-admin";
  f.claims.email = "farmer-admin@onesa.test";
  const { cookie } = await f.signIn("/login?return=%2Fadmin%3Fproduct%3Dfarmer");
  const csrf = await f.csrfOf(cookie, "/admin?product=farmer");
  const attempt = await f.call("/admin/change", "POST", new URLSearchParams({
    csrf, product: "farmer", kind: "deletion-step", id: f.member.id, target: "farmer", status: "completed",
  }), { cookie, origin });
  assert.equal(attempt.status, 403);
  // Without a management client, the Auth0 step says which user to delete by hand.
  f.claims.sub = "oidc|closure-admin";
  f.claims.email = "admin@onesa.test";
  const admin = await f.signIn("/login?return=%2Fadmin");
  const queue = await (await f.call("/admin", "GET", undefined, { cookie: admin.cookie })).text();
  assert.match(queue, /Delete <code>oidc\|closure-member<\/code> in the Auth0 dashboard/);
  assert.doesNotMatch(queue, /Remove Auth0 sign-in/);
  assert.equal(f.store.one("SELECT status FROM account_deletion_outbox WHERE id=? AND target='farmer'", f.member.id).status, "pending");
});

test("an administrator resets someone else's lost authenticator, never their own", async t => {
  const f = await fixture(t);
  const memberSession = await f.signIn("/login");
  f.store.run("INSERT INTO account_authenticators VALUES(?,?,?,?)", f.member.id, "sealed", 0, Date.now());
  f.store.run("INSERT INTO account_authenticators VALUES(?,?,?,?)", f.admin.id, "sealed", 0, Date.now());
  f.claims.sub = "oidc|closure-admin";
  f.claims.email = "admin@onesa.test";
  const { cookie } = await f.signIn("/login?return=%2Fadmin");
  const own = await (await f.call("/admin?id=" + f.admin.id, "GET", undefined, { cookie })).text();
  assert.doesNotMatch(own, /Reset authenticator/);
  const other = await (await f.call("/admin?id=" + f.member.id, "GET", undefined, { cookie })).text();
  assert.match(other, /<summary>Reset authenticator<\/summary>/);
  const csrf = other.match(/name="csrf" value="([^"]+)"/)[1];
  const revision = f.store.one("SELECT revision FROM accounts WHERE id=?", f.member.id).revision;
  const reset = await f.call("/admin/change", "POST", new URLSearchParams({
    csrf, kind: "authenticator-reset", id: f.member.id, revision: String(revision),
  }), { cookie, origin });
  assert.equal(reset.status, 303);
  assert.equal(f.store.one("SELECT count(*) AS n FROM account_authenticators WHERE id=?", f.member.id).n, 0);
  assert.equal(f.store.one("SELECT count(*) AS n FROM sessions WHERE id=?", f.member.id).n, 0);
  assert.equal(f.store.one("SELECT count(*) AS n FROM audit WHERE action='authenticator-reset' AND target=? AND actor=?", f.member.id, f.admin.id).n, 1);
  assert.match(await (await f.call("/account", "GET", undefined, { cookie: memberSession.cookie })).text(), /<h1>One account, all of Onesa<\/h1>/);
  // A stale form (old revision) and your own authenticator are refused.
  assert.equal((await f.call("/admin/change", "POST", new URLSearchParams({
    csrf, kind: "authenticator-reset", id: f.member.id, revision: String(revision),
  }), { cookie, origin })).status, 409);
  assert.throws(() => f.store.resetAuthenticator(f.admin.id, f.admin.id,
    f.store.one("SELECT revision FROM accounts WHERE id=?", f.admin.id).revision), /Another administrator/);
  assert.equal(f.store.one("SELECT count(*) AS n FROM account_authenticators WHERE id=?", f.admin.id).n, 1);
});
