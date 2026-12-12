import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStore, retentionCutoff, registrations, productAdministratorRequests } from "../src/store.js";
import { createApp } from "../src/web.js";
import { configuration } from "../src/server.js";

const origin = "https://account.onesa.test";
const issuer = "https://auth.onesa.test/";
const mail = { apiKey: "re_test_key_for_identity", from: "Onesa <account@mail.onesa.test>", replyTo: "info@onesa.test" };

// Swap fetch for the Resend API; each test says how Resend answers.
function resend(t, answer = () => Response.json({ id: "4ef9a417-02e9-4d39-ad75-9611e0fcc33c" })) {
  const sent = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    sent.push({ url: String(url), headers: options.headers, body: JSON.parse(options.body) });
    return answer(sent.length);
  };
  t.after(() => { globalThis.fetch = realFetch; });
  return sent;
}

async function fixture(t, { withMail = true } = {}) {
  const store = openStore(":memory:");
  t.after(() => store.db.close());
  const member = store.register(issuer, "oidc|mail-member", "member@onesa.test", "", "user");
  store.change("bootstrap", member.id, 1, { kind: "status", status: "active" });
  store.change("bootstrap", member.id, 2, { kind: "grant", product: "farmer", role: "user", status: "active" });
  const admin = store.register(issuer, "oidc|mail-admin", "admin@onesa.test", "", "user");
  store.change("bootstrap", admin.id, 1, { kind: "status", status: "active" });
  store.change("bootstrap", admin.id, 2, { kind: "grant", product: "identity", role: "administrator", status: "active" });
  let who = { sub: "oidc|mail-member", email: "member@onesa.test" };
  const app = createApp(store, {
    origin, issuer, clientId: "account-client", policyKey: "isolated-test-policy-key",
    resources: new Map([["https://api.farmer.onesa.test", { product: "farmer", clients: ["farmer-web"] }]]),
    ...(withMail ? { mail } : {}),
  }, {
    authorize: async params => issuer + "authorize?" + new URLSearchParams(params),
    redeem: async () => ({ iss: issuer, ...who, email_verified: true, "https://onesa.eu/claims/mfa_time": Math.floor(Date.now() / 1000) }),
  });
  const call = (path, method = "GET", body, headers = {}) =>
    app(new Request(origin + path, { method, headers, ...(body === undefined ? {} : { body }) }));
  async function signIn(as, path = "/login") {
    who = as;
    const start = await call(path);
    const state = new URL(start.headers.get("location")).searchParams.get("state");
    const done = await call("/callback?code=fixture&state=" + state, "GET", undefined,
      { cookie: start.headers.getSetCookie()[0].split(";")[0] });
    return done.headers.getSetCookie().find(v => v.startsWith("__Host-onesa-session=")).split(";")[0];
  }
  const csrfOf = html => html.match(/name="csrf" value="([^"]+)"/)[1];
  async function requestDeletion() {
    const cookie = await signIn({ sub: "oidc|mail-member", email: "member@onesa.test" });
    const confirm = await (await call("/account/delete", "GET", undefined, { cookie })).text();
    const done = await call("/account/delete", "POST", new URLSearchParams({ csrf: csrfOf(confirm), confirm: "DELETE" }), { cookie, origin });
    assert.equal(done.status, 200);
    return done.text();
  }
  return { store, member, admin, app, call, signIn, csrfOf, requestDeletion };
}

test("the deletion page says what is kept, for how long and why", async t => {
  const f = await fixture(t, { withMail: false });
  const html = await (await f.call("/delete-account")).text();
  assert.match(html, /<h2 id="what-we-keep">What we keep, and for how long<\/h2>/);
  assert.match(html, /books and annual accounts stay for 10 years, invoices and receipts for 8 years, and business letters for 6 years \(§ 257 HGB, § 147 AO\)/);
  assert.match(html, /the reference and dates, without your email address\. It shows we did what you asked, and goes 12 months after we finish/);
  assert.match(html, /They go 12 months after each change\.<\/li>/);
  assert.doesNotMatch(html, /third year|§§ 195, 199 BGB/);
  assert.doesNotMatch(html, /as long as the law requires/);
  assert.match(html, /We finish within 30 days of your request\.</);
  const done = await f.requestDeletion();
  assert.match(done, /href="\/delete-account#what-we-keep">see what we keep<\/a>/);
  assert.doesNotMatch(done, /emailing a confirmation/);
  assert.equal(f.store.one("SELECT count(*) AS n FROM mail_outbox").n, 0);
});

test("a deletion request is confirmed by email through Resend, once", async t => {
  const sent = resend(t);
  const f = await fixture(t);
  assert.match(await (await f.call("/delete-account")).text(), /and email you when we start and when we’re done\./);
  const done = await f.requestDeletion();
  assert.match(done, /We’re emailing a confirmation to <strong><!--email_off-->member@onesa\.test/);
  const reference = f.store.one("SELECT reference FROM account_deletion_requests WHERE id=?", f.member.id).reference;
  const queued = f.store.one("SELECT * FROM mail_outbox");
  assert.deepEqual([queued.kind, queued.recipient, queued.account_id], ["deletion-requested", "member@onesa.test", f.member.id]);

  assert.equal(await f.app.mailer.deliver(), 1);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].url, "https://api.resend.com/emails");
  assert.equal(sent[0].headers.authorization, "Bearer " + mail.apiKey);
  assert.equal(sent[0].headers["idempotency-key"], queued.id);
  assert.deepEqual([sent[0].body.from, sent[0].body.to, sent[0].body.reply_to], [mail.from, ["member@onesa.test"], mail.replyTo]);
  assert.equal(sent[0].body.subject, "We’re deleting your Onesa account (" + reference + ")");
  assert.match(sent[0].body.text, /Didn’t ask for this\? Reply to this email or write to info@onesa\.eu straight away/);
  assert.match(sent[0].body.text, /https:\/\/account\.onesa\.test\/delete-account#what-we-keep/);
  assert.match(sent[0].body.html, /<a href="https:\/\/account\.onesa\.test\/delete-account#what-we-keep">/);
  // The company lockup with the main logo's boxed UG, as on Account pages with no product.
  assert.match(sent[0].body.html, /onesa<span style="display:inline-block;box-sizing:border-box;width:14px;height:11px;[^"]*border:1px solid #102B29;font-size:6px;[^"]*">UG<\/span>/);
  assert.doesNotMatch(sent[0].body.html, />account<\/span>/);
  assert.equal(f.store.one("SELECT count(*) AS n FROM mail_outbox").n, 0);
  const audit = f.store.one("SELECT actor,detail FROM audit WHERE action='mail-sent' AND target=?", f.member.id);
  assert.deepEqual([audit.actor, JSON.parse(audit.detail)], ["mail", { kind: "deletion-requested", receipt: "4ef9a417-02e9-4d39-ad75-9611e0fcc33c" }]);
  assert.doesNotMatch(audit.detail, /member@onesa\.test/);
  assert.equal(await f.app.mailer.deliver(), 0);
  assert.equal(sent.length, 1);
});

test("mail is retried while Resend is down and given up when Resend refuses it", async t => {
  const statuses = [500, 0, 200, 422];
  const sent = resend(t, n => {
    if (statuses[n - 1] === 0) throw new TypeError("fetch failed");
    return Response.json({ id: "receipt-" + n }, { status: statuses[n - 1] });
  });
  const f = await fixture(t);
  await f.requestDeletion();
  const now = Date.now();
  assert.equal(await f.app.mailer.deliver(now), 0);
  let row = f.store.one("SELECT attempts,next_attempt_at FROM mail_outbox");
  assert.deepEqual([row.attempts, row.next_attempt_at], [1, now + 60000]);
  assert.equal(await f.app.mailer.deliver(now + 30000), 0);
  assert.equal(sent.length, 1);
  assert.equal(await f.app.mailer.deliver(now + 60000), 0);
  row = f.store.one("SELECT attempts,next_attempt_at FROM mail_outbox");
  assert.deepEqual([row.attempts, row.next_attempt_at], [2, now + 60000 + 300000]);
  assert.equal(await f.app.mailer.deliver(now + 360000), 1);
  assert.equal(new Set(sent.map(request => request.headers["idempotency-key"])).size, 1);

  // A refusal (for example an unverified sender) is recorded and dropped.
  f.app.mailer.queue({ account: f.member.id, kind: "deletion-requested", to: "member@onesa.test", subject: "s", text: "t", html: "<p>t</p>" });
  assert.equal(await f.app.mailer.deliver(), 0);
  assert.equal(f.store.one("SELECT count(*) AS n FROM mail_outbox").n, 0);
  assert.deepEqual(JSON.parse(f.store.one("SELECT detail FROM audit WHERE action='mail-failed'").detail),
    { kind: "deletion-requested", status: 422 });
});

test("finishing a deletion emails the old address before it's removed", async t => {
  const sent = resend(t);
  const f = await fixture(t);
  await f.requestDeletion();
  const reference = f.store.one("SELECT reference FROM account_deletion_requests WHERE id=?", f.member.id).reference;
  for (const { target } of f.store.all("SELECT target FROM account_deletion_outbox WHERE id=?", f.member.id))
    f.store.deletionStep(f.admin.id, f.member.id, target, "completed", "Removed");
  const cookie = await f.signIn({ sub: "oidc|mail-admin", email: "admin@onesa.test" }, "/login?return=%2Fadmin");
  const queue = await (await f.call("/admin", "GET", undefined, { cookie })).text();
  assert.match(queue, /after emailing the person that their account is deleted/);
  const finished = await f.call("/admin/change", "POST", new URLSearchParams({
    csrf: f.csrfOf(queue), kind: "deletion-finish", id: f.member.id }), { cookie, origin });
  assert.equal(finished.status, 303);
  // The request email that never went out was dropped with the account data.
  const mails = f.store.all("SELECT kind,recipient FROM mail_outbox");
  assert.deepEqual(mails.map(m => [m.kind, m.recipient]), [["deletion-completed", "member@onesa.test"]]);
  assert.equal(f.store.one("SELECT email FROM accounts WHERE id=?", f.member.id).email, "deleted-" + f.member.id + "@deleted.invalid");
  assert.equal(await f.app.mailer.deliver(), 1);
  assert.equal(sent[0].body.subject, "Your Onesa account is deleted (" + reference + ")");
  assert.match(sent[0].body.text, /This is the last email we’ll send to this address/);
  assert.equal(f.store.one("SELECT count(*) AS n FROM mail_outbox").n, 0);
});

test("retention removes old history behind a checkpoint, and nothing newer", async t => {
  const dir = mkdtempSync(join(tmpdir(), "identity-retention-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "identity.sqlite");
  let store = openStore(path);
  const member = store.register(issuer, "oidc|old-member", "old@onesa.test", "", "user");
  store.change("bootstrap", member.id, 1, { kind: "status", status: "active" });
  store.requestDeletion(member.id);
  for (const target of store.all("SELECT target FROM account_deletion_outbox WHERE id=?", member.id).map(row => row.target))
    store.deletionStep("admin", member.id, target, "completed");
  store.finishDeletion("admin", member.id);
  store.run(`INSERT INTO mail_outbox(id,account_id,kind,recipient,subject,text,html,created_at,next_attempt_at)
    VALUES('stale',NULL,'test','someone@onesa.test','s','t','h',?,?)`, Date.now() - 8 * 86400000, Date.now());
  const before = store.verifyAuditChain();
  const latest = store.one("SELECT max(seq) AS seq FROM audit").seq;

  // Today nothing is old enough: only the week-old email goes.
  assert.deepEqual(store.applyRetention(), { auditEntries: 0, deletionRecords: 0, mails: 1, carried: 0 });
  assert.equal(store.one("SELECT count(*) AS n FROM account_deletion_requests").n, 1);
  assert.throws(() => store.run("DELETE FROM audit WHERE seq=1"), /append-only/);

  // Four years on, everything from this year is past its retention period.
  const later = Date.UTC(new Date().getUTCFullYear() + 4, 5, 1);
  assert.equal(retentionCutoff(later), Date.UTC(new Date().getUTCFullYear() + 3, 5, 1));
  assert.equal(retentionCutoff(Date.UTC(2027, 2, 15, 10, 30)), Date.UTC(2026, 2, 15));
  const removed = store.applyRetention(later);
  assert.equal(removed.auditEntries, latest + 1);
  assert.equal(removed.deletionRecords, 1);
  assert.equal(store.one("SELECT count(*) AS n FROM account_deletion_outbox").n, 0);
  assert.equal(store.one("SELECT email FROM accounts WHERE id=?", member.id).email, "deleted-" + member.id + "@deleted.invalid");
  const checkpoint = store.one("SELECT * FROM audit_checkpoint");
  assert.equal(checkpoint.seq, latest + 1);
  assert.ok(before.entries > 0);
  // The chain continues from the checkpoint, survives a restart, and newer
  // entries still can't be removed or the checkpoint moved back.
  const record = store.one("SELECT seq,action,prev_hash,detail FROM audit");
  assert.deepEqual([record.seq, record.action, record.prev_hash], [latest + 2, "apply-retention", checkpoint.entry_hash]);
  assert.deepEqual(JSON.parse(record.detail), { before: retentionCutoff(later), auditEntries: latest + 1, deletionRecords: 1, mails: 0, carried: 0 });
  store.db.close();
  store = openStore(path);
  t.after(() => store.db.close());
  assert.equal(store.verifyAuditChain().entries, 1);
  store.audit("admin", "probe", null, {});
  assert.equal(store.verifyAuditChain().entries, 2);
  assert.throws(() => store.run("DELETE FROM audit WHERE seq=?", latest + 2), /append-only/);
  assert.throws(() => store.run("UPDATE audit_checkpoint SET seq=seq-1"), /only moves forward/);
  assert.throws(() => store.run("DELETE FROM audit_checkpoint"), /is kept/);
  assert.throws(() => store.run("UPDATE audit SET detail='{}'"), /append-only/);
});

test("retention keeps each account's current registrations, staff access and requests", t => {
  const store = openStore(":memory:");
  t.after(() => store.db.close());
  const admin = store.register(issuer, "oidc|keeper-admin", "keeper-admin@onesa.test", "", "user");
  store.change("bootstrap", admin.id, 1, { kind: "status", status: "active" });
  store.change("bootstrap", admin.id, 2, { kind: "grant", product: "identity", role: "administrator", status: "active" });
  const revision = id => store.one("SELECT revision FROM accounts WHERE id=?", id).revision;
  // A member with an approved shared registration, approved PasoFi staff
  // access and a pending administrator request: all state kept in the log.
  const member = store.register(issuer, "oidc|keeper", "keeper@onesa.test", "", "user");
  store.change("bootstrap", member.id, revision(member.id), { kind: "status", status: "active" });
  store.change(admin.id, member.id, revision(member.id), { kind: "registration", tier: "user", status: "active" });
  store.requestProductStaff(member.id);
  store.change(admin.id, member.id, revision(member.id), { kind: "product-staff-review", product: "pasofi", status: "active" }, "pasofi");
  store.audit(member.id, "product-administrator-request", member.id, { product: "factory", status: "pending" });
  // Someone who left carries nothing forward.
  const leaver = store.register(issuer, "oidc|leaver", "leaver@onesa.test", "", "user");
  store.change("bootstrap", leaver.id, revision(leaver.id), { kind: "status", status: "active" });
  store.requestDeletion(leaver.id);
  const before = [registrations(store.db, member.id), store.staffRequest(member.id), productAdministratorRequests(store.db, member.id)];
  assert.deepEqual([...before[0]], [["user", "active"]]);
  assert.equal(before[1], "active");

  // Four years on, all of today's history is past its retention period.
  const later = Date.UTC(new Date().getUTCFullYear() + 4, 5, 1);
  const realNow = Date.now;
  Date.now = () => later;
  t.after(() => { Date.now = realNow; });
  const removed = store.applyRetention(later);
  // The admin's own pending registration is current state too.
  assert.equal(removed.carried, 4);
  assert.ok(removed.auditEntries > 4);
  assert.deepEqual([...registrations(store.db, member.id)], [...before[0]]);
  assert.equal(store.staffRequest(member.id), "active");
  assert.deepEqual([...productAdministratorRequests(store.db, member.id)], [...before[2]]);
  assert.equal(registrations(store.db, leaver.id).size, 0);
  assert.ok(store.verifyAuditChain().entries >= 4);
  // The carried state is recent now, so the next run carries nothing again.
  assert.deepEqual(store.applyRetention(later), { auditEntries: 0, deletionRecords: 0, mails: 0, carried: 0 });
});

test("mail stays off without a Resend key, and its settings are checked", () => {
  const base = {
    OIDC_ISSUER: issuer, IDENTITY_ORIGIN: origin, OIDC_CLIENT_ID: "account-client",
    OIDC_CLIENT_SECRET: "controlled-client-secret", ACTION_POLICY_KEY: "x".repeat(32),
    RESOURCE_CLIENTS_JSON: JSON.stringify({ "https://api.farmer.onesa.test": { product: "farmer", clients: ["farmer-web"] } }),
  };
  assert.equal(configuration(base).mail, undefined);
  const resendEnv = { ...base, IDENTITY_MAIL_PROVIDER: "resend", RESEND_API_KEY: "re_valid_key_123",
    IDENTITY_MAIL_FROM: "Onesa <account@mail.onesa.eu>", IDENTITY_MAIL_REPLY_TO: "info@onesa.eu" };
  assert.deepEqual(configuration(resendEnv).mail,
    { apiKey: "re_valid_key_123", from: "Onesa <account@mail.onesa.eu>", replyTo: "info@onesa.eu" });
  assert.throws(() => configuration({ ...resendEnv, IDENTITY_MAIL_PROVIDER: "smtp" }), /Invalid IDENTITY_MAIL_PROVIDER/);
  assert.throws(() => configuration({ ...resendEnv, RESEND_API_KEY: "not-a-key" }), /Resend API key/);
  assert.throws(() => configuration({ ...resendEnv, IDENTITY_MAIL_FROM: "account@mail.onesa.eu" }), /must look like/);
  assert.throws(() => configuration({ ...resendEnv, IDENTITY_MAIL_FROM: undefined }), /IDENTITY_MAIL_FROM is required/);
  assert.throws(() => configuration({ ...resendEnv, IDENTITY_MAIL_REPLY_TO: "nobody" }), /Invalid IDENTITY_MAIL_REPLY_TO/);
});
