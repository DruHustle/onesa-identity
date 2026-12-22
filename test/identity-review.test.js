import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { openStore, digest, platformGrant, productAdministratorRequests } from "../src/store.js";
import { createApp } from "../src/web.js";
import { accountAuthenticator, authenticatorCode } from "../src/authenticator.js";
import { brandedProducts, currentBrand, productBrand } from "../src/brands.js";
import { registrationReturns } from "../src/registration-returns.js";
import { applySnapshot, replayDelta, rollbackDelta } from "../migration/reconcile.js";
import { prepareLegacyRollback } from "../migration/legacy-rollback.js";
import stepUp from "../auth0/step-up.cjs";

// Regression tests for the December 2026 review of Onesa Account.
const origin = "https://account.onesa.test";
const issuer = "https://auth.onesa.test/";
const policyKey = "isolated-test-policy-key";
const authenticatorKey = Buffer.alloc(32, 7);
const pasofiApi = "https://api.pasofi.onesa.test";

function fixture(t, { mail, authenticator = true } = {}) {
  const store = openStore(":memory:");
  t.after(() => store.db.close());
  const env = {
    origin, issuer, clientId: "account-client", policyKey, mail,
    connection: "Username-Password-Authentication",
    ...(authenticator ? { authenticatorKey } : {}),
    registrationReturns: registrationReturns("https://account.onesa.eu"),
    resources: new Map([
      ["https://api.farmer.onesa.test", { product: "farmer", clients: ["farmer-web"] }],
      ["https://api.factory.onesa.test", { product: "factory", clients: ["factory-web"] }],
      [pasofiApi, { product: "pasofi", clients: ["pasofi-web"], members: [
        { product: "mobile", clients: ["mobile-web"], callbacks: ["https://mobile.onesa.test/callback"] }] }],
    ]),
  };
  let identity = {}, failure;
  const app = createApp(store, env, {
    authorize: async params => issuer + "authorize?" + new URLSearchParams(params),
    redeem: async () => { if (failure) throw failure; return { iss: issuer, email_verified: true, ...identity }; },
  });
  const call = (path, { method = "GET", form, cookie, headers = {}, body } = {}) => app(new Request(origin + path, {
    method: form ? "POST" : method,
    headers: { ...(form ? { origin, "content-type": "application/x-www-form-urlencoded" } : {}), ...(cookie ? { cookie } : {}), ...headers },
    ...(form ? { body: new URLSearchParams(form).toString() } : body === undefined ? {} : { body }),
  }));
  const person = (name, status = "active") => {
    const account = store.register(issuer, "auth0|" + name, name + "@onesa.test", "", undefined, null, undefined, true);
    if (account.status !== status) store.run("UPDATE accounts SET status=? WHERE id=?", status, account.id);
    return account.id;
  };
  const revision = id => store.one("SELECT revision FROM accounts WHERE id=?", id).revision;
  const change = (id, operation, scope) => store.change("bootstrap", id, revision(id), operation, scope);
  const grant = (id, product, role, status = "active") => change(id, { kind: "grant", product, role, status });
  const session = (id, verified = false) => {
    const token = randomUUID() + randomUUID(), csrf = randomUUID();
    store.run("INSERT INTO sessions VALUES(?,?,?,?,?)", digest(token), id, csrf, Date.now() + 1800000, verified ? Date.now() : 0);
    return { token, csrf, hash: digest(token), cookie: "__Host-onesa-session=" + token };
  };
  const administrator = () => {
    const id = person("identity-admin");
    grant(id, "identity", "administrator");
    return { id, ...session(id, true) };
  };
  // Follows a sign-in route through the fake provider.
  const signIn = async (path, name, cookie = "", { email = name + "@onesa.test", error } = {}) => {
    const start = await call(path, { cookie });
    assert.equal(start.status, 303, path);
    const state = new URL(start.headers.get("location")).searchParams.get("state");
    identity = { sub: "auth0|" + name, email };
    failure = error;
    return call("/callback?code=fixture&state=" + state,
      { cookie: [start.headers.getSetCookie()[0].split(";")[0], cookie].filter(Boolean).join("; ") });
  };
  return { store, env, app, call, person, revision, change, grant, session, administrator, signIn };
}
const decision = async (f, name, audience, client, extra = {}) => {
  const response = await f.call("/internal/decision", { method: "POST", headers: { authorization: "Bearer " + policyKey },
    body: JSON.stringify({ subject: "auth0|" + name, audience, client, ...extra }) });
  return { status: response.status, ...(response.status === 200 ? await response.json() : {}) };
};
const secretBytes = key => Buffer.from([...key].map(c => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0"))
  .join("").match(/.{8}/g).map(byte => parseInt(byte, 2)));
const codeFor = (key, at) => authenticatorCode(secretBytes(key), Math.floor(at / 30000));
// A page a person can act on: a heading, a sentence, and somewhere to go next.
const readable = async (response, status, heading) => {
  assert.equal(response.status, status);
  const html = await response.text();
  assert.match(html, heading);
  const main = html.match(/<main[^>]*>([\s\S]*)<\/main>/)[1];
  assert.match(main, /<p[^>]*>[^<]/);
  assert.match(main, /<a [^>]*href=|<form /);
  return html;
};

test("1: revoking the administrator role from an account also ends the product's own assignment", async t => {
  const f = fixture(t);
  const boss = f.administrator();
  const lead = f.person("lead");
  f.store.requestRegistration(lead, "admin", "factory");
  f.change(lead, { kind: "product-administrator-review", product: "factory", status: "active" }, "factory");
  assert.deepEqual((await decision(f, "lead", "https://api.factory.onesa.test", "factory-web")).roles, ["administrator"]);
  const detail = await (await f.call("/admin?id=" + lead, { cookie: boss.cookie })).text();
  assert.match(detail, /<strong>Onesa Factory<\/strong><span class="muted">Product administrator<\/span>/);
  assert.match(detail, />Remove administrator<\/button>/);

  const revoked = await f.call("/admin/change", { cookie: boss.cookie, form: { csrf: boss.csrf, id: lead, revision: f.revision(lead),
    kind: "grant", assignment: "factory/administrator", status: "revoked" } });
  assert.equal(revoked.status, 303);
  assert.equal(f.store.activeProductAdministrator(lead, "factory"), undefined);
  assert.equal(productAdministratorRequests(f.store.db, lead).get("factory"), "revoked");
  assert.equal((await decision(f, "lead", "https://api.factory.onesa.test", "factory-web")).status, 403);
  assert.equal((await f.call("/admin?product=factory", { cookie: f.session(lead, true).cookie })).status, 403);
  assert.ok(f.store.one("SELECT 1 FROM audit WHERE target=? AND action='administrator-revoke'", lead));
  assert.doesNotThrow(() => f.store.verifyAuditChain());
});

test("1: a downgrade ends the assignment too, and an approved request no longer reads as active", t => {
  const f = fixture(t);
  const lead = f.person("lead");
  f.change(lead, { kind: "product-administrator", product: "farmer", status: "active" }, "farmer");
  f.grant(lead, "farmer", "user");
  assert.equal(f.store.activeProductAdministrator(lead, "farmer"), undefined);
  assert.equal(f.store.activeGrant(lead, "farmer").role, "user");
  // The role was held as a grant only, so there is no assignment to end.
  const other = f.person("other");
  f.store.requestRegistration(other, "admin", "factory");
  f.grant(other, "factory", "administrator");
  f.change(other, { kind: "product-administrator-review", product: "factory", status: "active" }, "factory");
  f.grant(other, "factory", "administrator", "revoked");
  assert.equal(productAdministratorRequests(f.store.db, other).get("factory"), "revoked");
});

// Two stores that share one imported baseline, as in a rehearsed rollback.
function recovery(t) {
  const id = randomUUID(), key = "review-recovery";
  const snapshot = { version: 1, accounts: [{ id, email: "member@onesa.test", status: "active", role: "member" }],
    grants: [{ id, product: "farmer", role: "user", status: "active" }], docs: [], registrations: [], drone_memberships: [] };
  const proofs = [{ id, issuer, subject: "auth0|member", method: "dual-authentication", receipt: "receipt-1" }];
  const [source, restored] = [openStore(":memory:"), openStore(":memory:")];
  t.after(() => { source.db.close(); restored.db.close(); });
  for (const store of [source, restored]) applySnapshot(store, key, snapshot, proofs, issuer);
  const change = (operation, scope) => source.change("bootstrap", id,
    source.one("SELECT revision FROM accounts WHERE id=?", id).revision, operation, scope);
  return { id, key, snapshot, proofs, source, restored, change };
}

test("2: a rollback carries revoked product administrators and platform administrators", t => {
  const r = recovery(t);
  r.change({ kind: "product-administrator", product: "farmer", status: "active" }, "farmer");
  r.change({ kind: "grant", product: "farmer", role: "administrator", status: "revoked" });
  r.source.run("INSERT INTO grants VALUES(?,?,'administrator','active')", r.id, platformGrant);
  const delta = rollbackDelta(r.source, r.key);
  assert.equal(replayDelta(r.restored, delta).replay, false);
  assert.equal(r.restored.one("SELECT status FROM product_administrators WHERE id=?", r.id).status, "revoked");
  assert.equal(r.restored.activeGrant(r.id, platformGrant).role, "administrator");
  assert.equal(replayDelta(r.restored, delta).replay, true);
  const broken = structuredClone(delta);
  broken.changed[0].grants.find(grant => grant.product === platformGrant).role = "owner";
  assert.throws(() => replayDelta(recovery(t).restored, broken), /./);
  const plan = prepareLegacyRollback(r.source.db, r.key, r.snapshot, r.proofs, issuer);
  assert.equal(plan.rows.length, 1);
});

test("3: a rollback restores deletion requests with their steps, and can be repeated", t => {
  const r = recovery(t);
  r.source.requestDeletion(r.id);
  r.source.deletionStep("bootstrap", r.id, "farmer", "completed", "2 farms removed");
  const delta = rollbackDelta(r.source, r.key);
  assert.equal(delta.version, 3);
  assert.equal(replayDelta(r.restored, delta).replay, false);
  for (const query of ["SELECT * FROM account_deletion_requests", "SELECT * FROM account_deletion_outbox ORDER BY target"])
    assert.deepEqual(r.restored.all(query), r.source.all(query));
  assert.equal(replayDelta(r.restored, delta).replay, true);
  r.restored.run("UPDATE account_deletion_outbox SET status='pending',receipt=NULL WHERE target='farmer'");
  assert.throws(() => replayDelta(r.restored, delta), /divergent account deletion requests/);
  const plan = prepareLegacyRollback(r.source.db, r.key, r.snapshot, r.proofs, issuer);
  assert.ok(plan.issues.some(issue => issue.reason === "account-deletion-in-progress"));
});

test("3: a finished deletion stays finished after a rollback", t => {
  const r = recovery(t);
  r.source.requestDeletion(r.id);
  for (const target of r.source.deletionTargets) r.source.deletionStep("bootstrap", r.id, target, "completed", "removed");
  r.source.finishDeletion("bootstrap", r.id);
  const delta = rollbackDelta(r.source, r.key);
  assert.equal(replayDelta(r.restored, delta).replay, false);
  assert.equal(r.restored.one("SELECT status FROM account_deletion_requests WHERE id=?", r.id).status, "reconciled");
  assert.match(r.restored.one("SELECT email FROM accounts WHERE id=?", r.id).email, /@deleted\.invalid$/);
  assert.equal(r.restored.lookup(issuer, "auth0|member"), undefined);
  assert.equal(replayDelta(r.restored, delta).replay, true);
});

test("3: older or damaged exports never drop a deletion request silently", t => {
  const older = delta => {
    const copy = structuredClone(delta);
    copy.version = 2;
    for (const row of copy.changed) delete row.deletion;
    return copy;
  };
  const r = recovery(t);
  r.source.requestDeletion(r.id);
  const delta = rollbackDelta(r.source, r.key);
  const before = r.restored.one("SELECT max(seq) AS seq FROM audit").seq;
  assert.throws(() => replayDelta(r.restored, older(delta)), /leaves out 1 account deletion request.*export the delta again/);
  const missing = structuredClone(delta);
  missing.changed[0].deletion = { request: null, steps: [] };
  assert.throws(() => replayDelta(r.restored, missing), /missing an account deletion request/);
  const noFields = structuredClone(delta);
  delete noFields.changed[0].deletion;
  assert.throws(() => replayDelta(r.restored, noFields), /missing an account deletion request/);
  const invalid = structuredClone(delta);
  invalid.changed[0].deletion.steps[0].status = "unknown";
  assert.throws(() => replayDelta(r.restored, invalid), /Invalid recovered account deletion request/);
  assert.equal(r.restored.one("SELECT max(seq) AS seq FROM audit").seq, before);
  assert.equal(r.restored.one("SELECT status FROM accounts WHERE id=?", r.id).status, "active");
  // With no deletion in its journal, an older export still replays.
  const plain = recovery(t);
  plain.change({ kind: "status", status: "suspended" });
  assert.equal(replayDelta(plain.restored, older(rollbackDelta(plain.source, plain.key))).replay, false);
  assert.equal(plain.restored.one("SELECT status FROM accounts WHERE id=?", plain.id).status, "suspended");
});

test("4: a first setup left open elsewhere can't replace an authenticator that now exists", t => {
  const f = fixture(t);
  const id = f.person("member");
  const authenticator = accountAuthenticator(f.store, authenticatorKey);
  const now = Date.now();
  const [first, second] = [f.session(id), f.session(id)];
  const open = [first, second].map(s => authenticator.start(s.hash, id, "/account", now));
  const keys = open.map((token, i) => authenticator.view(token, [first, second][i].hash, id, now).setupKey);
  assert.equal(authenticator.verify(open[0], first.hash, id, codeFor(keys[0], now), now).status, "verified");
  const installed = f.store.one("SELECT ciphertext FROM account_authenticators WHERE id=?", id).ciphertext;
  assert.equal(authenticator.view(open[1], second.hash, id, now), null);
  assert.equal(authenticator.verify(open[1], second.hash, id, codeFor(keys[1], now), now).status, "expired");
  assert.equal(f.store.one("SELECT ciphertext FROM account_authenticators WHERE id=?", id).ciphertext, installed);
  // The replacement flow, which the caller opens only after a fresh code, still works.
  const third = f.session(id);
  const replacing = authenticator.startReplacement(third.hash, id, "/account", now);
  const view = authenticator.view(replacing, third.hash, id, now);
  assert.equal(view.replacing, true);
  assert.equal(authenticator.verify(replacing, third.hash, id, codeFor(view.setupKey, now), now).status, "verified");
  assert.notEqual(f.store.one("SELECT ciphertext FROM account_authenticators WHERE id=?", id).ciphertext, installed);
});

test("5: with an authenticator, a recent password doesn't unlock account deletion", async t => {
  const f = fixture(t);
  const id = f.person("member"), other = f.person("other");
  const [enrolled, plain] = [f.session(id), f.session(other)];
  f.store.run("INSERT INTO account_authenticators VALUES(?,?,?,?)", id, "sealed", 0, Date.now());
  for (const s of [enrolled, plain]) f.store.run("INSERT INTO recent_sign_ins VALUES(?,?)", s.hash, Date.now());
  assert.match(await (await f.call("/account/delete", { cookie: enrolled.cookie })).text(), /<h1>Confirm it’s you<\/h1>/);
  assert.match(await (await f.call("/account/delete", { cookie: plain.cookie })).text(), /Delete my account<\/button>/);
  await f.call("/account/delete", { cookie: enrolled.cookie, form: { csrf: enrolled.csrf, confirm: "DELETE" } });
  assert.equal(f.store.one("SELECT 1 FROM account_deletion_requests WHERE id=?", id), undefined);
  assert.equal(f.store.one("SELECT status FROM accounts WHERE id=?", id).status, "active");
});

test("6: a form sent after the session ended gets a page with a sign-in link, not a blocked redirect", async t => {
  const f = fixture(t);
  for (const [path, options, back] of [
    ["/admin?q=member", {}, "/admin"],
    ["/account/backup-codes", { form: { csrf: "old" } }, "/account#account-security"],
    ["/account/authenticator/replace", { form: { csrf: "old" } }, "/account#account-security"],
  ]) {
    const response = await f.call(path, options);
    assert.equal(response.headers.has("location"), false);
    assert.match(response.headers.get("content-security-policy"), /form-action 'self'(;|$)/);
    const html = await readable(response, 401, /<h1>Sign in to continue<\/h1>/);
    assert.ok(html.includes('href="/login?return=' + encodeURIComponent(back) + '"'), path);
  }
});

test("7: administration forms never answer with a blank page", async t => {
  const f = fixture(t);
  const boss = f.administrator();
  for (const path of ["/admin/change", "/admin/invite"]) {
    await readable(await f.call(path, { form: { csrf: "old", product: "factory" } }), 401, /<h1>Sign in to continue/);
    await readable(await f.call(path, { cookie: boss.cookie, form: { csrf: "old" } }), 403, /<h1>Reload administration/);
    await readable(await f.call(path, { cookie: boss.cookie, form: { csrf: boss.csrf }, headers: { origin: "https://example.net" } }),
      403, /<h1>Reload administration/);
    const opened = await f.call(path, { cookie: boss.cookie });
    assert.deepEqual([opened.status, opened.headers.get("location")], [303, "/admin"]);
  }
  const expired = await (await f.call("/admin/change", { form: { csrf: "old", product: "factory" } })).text();
  assert.ok(expired.includes("/login?return=" + encodeURIComponent("/admin?product=factory")));
  const wrongMethod = await f.call("/admin", { cookie: boss.cookie, form: { csrf: boss.csrf } });
  assert.equal(wrongMethod.headers.get("allow"), "GET, HEAD");
  await readable(wrongMethod, 405, /<h1>/);
});

test("8: a code check without an Account session leads to sign-in, not in a circle", async t => {
  const f = fixture(t);
  f.person("member");
  const html = await readable(await f.signIn("/verify-factor?return=" + encodeURIComponent("/account#account-security"), "member"),
    403, /<h1>Sign in first<\/h1>/);
  assert.ok(html.includes('href="/login?return=' + encodeURIComponent("/account#account-security") + '"'));
  assert.doesNotMatch(html, /href="\/(verify-factor|step-up)/);
});

test("9: a suspended, declined or deleted account gets a clear page at sign-in", async t => {
  const f = fixture(t);
  f.person("suspended", "suspended");
  f.person("rejected", "rejected");
  f.store.requestDeletion(f.person("leaving"));
  for (const name of ["suspended", "rejected", "leaving"]) {
    const response = await f.signIn("/login", name);
    assert.equal(response.headers.getSetCookie().some(value => /onesa-session=[^;]/.test(value)), false);
    const html = await readable(response, 403, /<h1>Account can’t be used<\/h1>/);
    assert.match(html, /action="\/logout"/);
    assert.match(html, /info@onesa\.eu/);
  }
});

test("10: requests from any account show even when 200 others sort before them", async t => {
  const f = fixture(t);
  const boss = f.administrator();
  for (let i = 0; i < 230; i++)
    f.store.run("INSERT INTO accounts(id,email,status) VALUES(?,?,'active')", randomUUID(), "a" + String(i).padStart(4, "0") + "@onesa.test");
  f.store.requestAccess(f.person("z-access"), "farmer");
  f.store.requestRegistration(f.person("z-registration"), "user");
  f.store.requestRegistration(f.person("z-administrator"), "admin", "factory");
  f.store.requestProductStaff(f.person("z-staff"));
  const decided = f.person("z-decided");
  f.store.requestRegistration(decided, "admin", "factory");
  f.change(decided, { kind: "product-administrator-review", product: "factory", status: "rejected" }, "factory");
  const html = await (await f.call("/admin", { cookie: boss.cookie })).text();
  const pending = html.slice(html.indexOf("<h2>Pending requests</h2>"), html.indexOf("<h2>Other accounts</h2>"));
  for (const name of ["z-access", "z-registration", "z-administrator", "z-staff"]) assert.ok(pending.includes(name + "@onesa.test"), name);
  assert.doesNotMatch(html, /z-decided@/);
  assert.match(html, /Showing the first 200 accounts\. Use search/);
  assert.match(await (await f.call("/admin?q=z-decided", { cookie: boss.cookie })).text(), /z-decided@/);
});

test("11: Sign out works from the page that shows new backup codes", async t => {
  const f = fixture(t);
  const id = f.person("member");
  f.store.run("INSERT INTO account_authenticators VALUES(?,?,?,?)", id, "sealed", 0, Date.now());
  const s = f.session(id, true);
  const response = await f.call("/account/backup-codes", { cookie: s.cookie, form: { csrf: s.csrf } });
  // no-referrer would make the browser send "Origin: null" with the next form.
  assert.equal(response.headers.get("referrer-policy"), "same-origin");
  assert.match(response.headers.get("cache-control"), /no-store/);
  assert.match(await response.text(), /<ol class="backup-codes">/);
});

test("12: a refused change explains itself and leads back", async t => {
  const f = fixture(t);
  const boss = f.administrator();
  f.person("member");
  const html = await readable(await f.call("/admin/invite", { cookie: boss.cookie, form: { csrf: boss.csrf, email: "member@onesa.test" } }),
    409, /<h1>That didn’t go through<\/h1><p>An account already exists for this address; manage the existing account\.<\/p>/);
  assert.match(html, /href="\/admin">Back to administration<\/a>/);
  const collision = await readable(await f.signIn("/login", "second", "", { email: "member@onesa.test" }), 409, /<h1>This email already has an account<\/h1>/);
  assert.match(collision, /action="\/logout"/);
  assert.match(collision, /info@onesa\.eu/);
  await readable(await f.signIn("/register?invite=" + "A".repeat(43), "invited"), 409, /<h1>This invitation can’t be used<\/h1>/);
  assert.equal(f.store.lookup(issuer, "auth0|invited"), undefined);
});

test("13: older result pages say what happened in plain words and offer the next step", async t => {
  const f = fixture(t);
  const boss = f.administrator();
  const member = f.session(f.person("member"));
  t.mock.method(console, "error", () => {});
  const failed = await readable(await f.signIn("/login", "member", "", { error: Error("provider") }), 503, /<h1>Sign-in didn’t work<\/h1>/);
  assert.match(failed, /mention reference <strong>[0-9A-F]{12}<\/strong>/);
  assert.match(failed, />Sign in again<\/a>/);
  f.store.run("INSERT INTO recovery_limit VALUES(?,?)", f.store.lookup(issuer, "auth0|member").id, Date.now() + 50000);
  await readable(await f.call("/account/recovery", { cookie: member.cookie, form: { csrf: member.csrf } }), 429, /<h1>Email already sent<\/h1>/);
  const invited = await f.call("/admin/invite", { cookie: boss.cookie, form: { csrf: boss.csrf, email: "new@onesa.test" } });
  const html = await readable(invited, 200, /<h1>Invitation created<\/h1>/);
  assert.match(html, /\/register\?invite=[\w-]{43}</);
  assert.match(html, /Back to administration/);
});

test("14: the deletion page lists every kind of access the person has", async t => {
  const f = fixture(t);
  const id = f.person("member");
  f.grant(id, "farmer", "user");
  f.grant(id, "logistics", "user", "revoked");
  f.change(id, { kind: "product-administrator", product: "factory", status: "active" }, "factory");
  f.store.requestProductStaff(id);
  const listed = async () => {
    const html = await (await f.call("/account/delete", { cookie: f.session(id, true).cookie })).text();
    return [...(html.match(/You’ll lose access to:<\/p><ul>([\s\S]*?)<\/ul>/)?.[1] ?? "").matchAll(/<li>([^<]+)<\/li>/g)].map(m => m[1]);
  };
  assert.deepEqual((await listed()).sort(), ["Onesa Factory", "Onesa Farmer", "PasoFi"]);
});

test("15: a rejected mail key or a busy provider delays email instead of losing it", async t => {
  const statuses = [401, 403, 408, 409, 200];
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  let sent = 0;
  globalThis.fetch = async () => Response.json({ id: "receipt" }, { status: statuses[sent++] });
  const f = fixture(t, { mail: { apiKey: "re_test_key", from: "Onesa <account@mail.onesa.test>" } });
  f.app.mailer.queue({ account: f.person("member"), kind: "deletion-requested", to: "member@onesa.test", subject: "s", text: "t", html: "<p>t</p>" });
  for (let attempt = 1; attempt <= 4; attempt++) {
    const due = f.store.one("SELECT next_attempt_at FROM mail_outbox").next_attempt_at;
    assert.equal(await f.app.mailer.deliver(due), 0);
    assert.equal(f.store.one("SELECT attempts FROM mail_outbox").attempts, attempt);
  }
  assert.equal(f.store.one("SELECT 1 FROM audit WHERE action='mail-failed'"), undefined);
  assert.equal(await f.app.mailer.deliver(f.store.one("SELECT next_attempt_at FROM mail_outbox").next_attempt_at), 1);
});

test("16: a malformed return address falls back to the account page", async t => {
  const f = fixture(t);
  f.person("member");
  for (const value of ["http://", "//", "https://[", "https://example.net/x"]) {
    const done = await f.signIn("/login?return=" + encodeURIComponent(value), "member");
    assert.equal(done.status, 303, value);
    assert.equal(new URL(done.headers.get("location"), origin).pathname, "/account", value);
  }
});

test("17: an incomplete invitation link says so before anyone signs in", async t => {
  const f = fixture(t);
  const token = "A".repeat(43);
  for (const path of ["/register?invite=short", "/login?invite=", "/register?invite=" + token + "x",
    "/register?invite=" + token + "&invite=" + token]) {
    const html = await readable(await f.call(path), 400, /<h1>This invitation link is incomplete<\/h1>/);
    assert.match(html, /Ask the person who invited you for a new link/);
  }
  assert.equal((await f.call("/register?invite=" + token)).status, 303);
});

test("18 and 36: control edges, focus rings and delete labels are visible in every look", () => {
  const luminance = hex => [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map(c => c <= .04045 ? c / 12.92 : ((c + .055) / 1.055) ** 2.4)
    .reduce((sum, c, i) => sum + c * [.2126, .7152, .0722][i], 0);
  const contrast = (a, b) => {
    const [x, y] = [luminance(a), luminance(b)].sort((m, n) => n - m);
    return (x + .05) / (y + .05);
  };
  for (const [name, b] of [["account", currentBrand()], ...brandedProducts().map(product => [product, productBrand(product)])]) {
    for (const ground of ["surface", "bg", "soft"]) {
      assert.ok(contrast(b.field, b[ground]) >= 3, name + " field on " + ground);
      assert.ok(contrast(b.focus, b[ground]) >= 3, name + " focus on " + ground);
      assert.ok(contrast(b.danger, b[ground]) >= 4.5, name + " danger on " + ground);
    }
    assert.ok(contrast(b.danger, b.dangerSoft) >= 4.5, name + " danger on hover");
    assert.equal(b.scheme, luminance(b.surface) > .5 ? "light" : "dark", name);
  }
});

test("19 and 33: every page has the legal links, and administrators keep their link", async t => {
  const f = fixture(t);
  const boss = f.administrator();
  for (const path of ["/", "/nope", "/access?product=factory&role=administrator", "/delete-account?product=pasofi"]) {
    const html = await (await f.call(path)).text();
    assert.match(html, /<footer>[\s\S]*href="https:\/\/onesa\.eu\/en\/impressum">Legal notice<\/a><a href="https:\/\/onesa\.eu\/en\/privacy">Privacy<\/a>/);
    assert.match(html, path.includes("pasofi") ? /href="tel:\+263715092221">PasoFi support</ : /href="mailto:info@onesa\.eu">Support</);
    assert.match(html, /<a href="\/account">My account<\/a>/);
  }
  for (const path of ["/account", "/nope", "/account/delete"])
    assert.match(await (await f.call(path, { cookie: boss.cookie })).text(), /<header>[\s\S]*<a href="\/admin">Administration<\/a>[\s\S]*<\/header>/);
});

test("20: an administrator isn't offered to remove themselves", async t => {
  const f = fixture(t);
  const lead = f.person("lead"), other = f.person("other");
  for (const id of [lead, other]) f.change(id, { kind: "product-administrator", product: "factory", status: "active" }, "factory");
  const html = await (await f.call("/admin?product=factory", { cookie: f.session(lead, true).cookie })).text();
  assert.equal(html.match(/>Remove administrator<\/button>/g).length, 1);
  assert.match(html, /lead@onesa\.test[\s\S]*?Another administrator must change this\./);
});

test("21: five wrong codes restart one check; ten pause the account", async t => {
  const f = fixture(t);
  const id = f.person("member");
  const authenticator = accountAuthenticator(f.store, authenticatorKey);
  const s = f.session(id), now = Date.now();
  const token = authenticator.start(s.hash, id, "/account", now);
  const wrong = codeFor(authenticator.view(token, s.hash, id, now).setupKey, now) === "000000" ? "000001" : "000000";
  for (let i = 0; i < 5; i++) authenticator.verify(token, s.hash, id, wrong, now);
  assert.equal(authenticator.view(token, s.hash, id, now).locked, "flow");
  assert.equal(authenticator.verify(token, s.hash, id, wrong, now).status, "limited");
  const next = authenticator.start(s.hash, id, "/account", now);
  for (let i = 0; i < 5; i++) authenticator.verify(next, s.hash, id, wrong, now);
  assert.equal(authenticator.view(authenticator.start(s.hash, id, "/account", now), s.hash, id, now).locked, "account");
});

test("24: HEAD answers like GET without a body, a cookie or a started sign-in", async t => {
  const f = fixture(t);
  for (const [path, status] of [["/", 200], ["/account", 200], ["/delete-account", 200], ["/health", 200], ["/readyz", 200],
    ["/admin", 403], ["/login", 200], ["/register", 200], ["/nope", 404]]) {
    const response = await f.call(path, { method: "HEAD" });
    if (path === "/admin") assert.ok([303, 403].includes(response.status));
    else assert.equal(response.status, status, path);
    assert.deepEqual(response.headers.getSetCookie(), [], path);
    if (path !== "/nope") assert.equal(await response.text(), "", path);
  }
  assert.equal(f.store.one("SELECT count(*) AS n FROM challenges").n, 0);
});

test("the page that confirms a deletion no longer offers Sign out", async t => {
  const f = fixture(t);
  const s = f.session(f.person("member"), true);
  const html = await (await f.call("/account/delete", { cookie: s.cookie, form: { csrf: s.csrf, confirm: "DELETE" } })).text();
  assert.match(html, /<h1>We’re deleting your account<\/h1>/);
  assert.doesNotMatch(html, /Sign out<\/button>/);
});

test("the Identity administrator list can't add a person who would get no access", async t => {
  const f = fixture(t);
  const boss = f.administrator();
  const member = f.person("member");
  assert.doesNotMatch(await (await f.call("/admin?product=identity", { cookie: boss.cookie })).text(), /name="email"/);
  const refused = await f.call("/admin/change", { cookie: boss.cookie, form: { csrf: boss.csrf, email: "member@onesa.test",
    kind: "product-administrator", product: "identity", status: "active" } });
  await readable(refused, 409, /under Manage product access/);
  assert.equal(f.store.activeProductAdministrator(member, "identity"), undefined);
});

test("the hosted step-up asks about the product the person is signing in to", async t => {
  const f = fixture(t);
  f.grant(f.person("lead"), "mobile", "administrator");
  const callback = "https://mobile.onesa.test/callback";
  assert.equal((await decision(f, "lead", pasofiApi, "mobile-web")).status, 403);
  assert.equal((await decision(f, "lead", pasofiApi, "mobile-web", { redirectUri: callback })).require_mfa, true);
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  let asked;
  globalThis.fetch = async (url, options) => { asked = JSON.parse(options.body); return Response.json({ product: "mobile", roles: ["administrator"], require_mfa: true }); };
  const challenged = [];
  await stepUp.onExecutePostLogin({
    secrets: { POLICY_URL: origin + "/internal/decision", POLICY_ORIGIN: origin, POLICY_KEY: policyKey },
    user: { user_id: "auth0|lead", email_verified: true, enrolledFactors: [{ type: "otp" }] },
    client: { client_id: "mobile-web" }, resource_server: { identifier: pasofiApi }, authentication: { methods: [] },
    transaction: { protocol: "oidc-basic-profile", redirect_uri: callback }, request: { query: {} },
  }, { access: { deny: reason => assert.fail(reason) }, transaction: { setMetadata() {} },
    authentication: { challengeWith: factor => challenged.push(factor), challengeWithAny: factors => challenged.push(factors),
      enrollWith() {}, enrollWithAny() {} } });
  assert.equal(asked.redirectUri, callback);
  assert.equal(challenged.length, 1);
});
