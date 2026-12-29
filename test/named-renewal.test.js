import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { accountAuthenticator, authenticatorCode } from "../src/authenticator.js";
import { digest, openStore } from "../src/store.js";
import { ns, origin, signInWorld } from "./sign-in-world.js";

const aiClient = "rvtdn6j5HU9UoOAtKqwwap0zScztP42a", phoneClient = "EZ1wcVKAy90hqXXye9w16oG0S34zoiPt";
const ai = "https://api.ai.onesa.test", drone = "https://api.drone.onesa.test", portal = "https://api.portal.onesa.test",
  docs = "https://api.docs.onesa.test", factory = "https://api.factory.onesa.test";
const claim = "https://onesa.eu/session";
// What Auth0 calls the browser session in the rule. The ID token's own `sid`
// may be another value; nothing may depend on it.
const session = "Zk3-session_of-the-admins-laptop", sid = "sid-as-the-id-token-shows-it";
const eightHours = 8 * 3600 * 1000;
const lines = { kept: "onesa refresh: session sent, factor kept", missing: "onesa refresh: session sent, factor missing",
  absent: "onesa refresh: session absent, factor missing", named: "onesa refresh: session named, factor missing" };

function world(t, { factorSession = true } = {}) {
  const w = signInWorld(t, {
    // The phone client is listed on purpose: the rule must still ignore its word.
    [ai]: { product: "ai", clients: [aiClient, phoneClient], ...(factorSession ? { factorSession } : {}) },
    [drone]: { product: "drone", clients: ["drone-web", aiClient], factorSession: true },
    [portal]: { product: "portal", clients: [aiClient, "portal-web"] },
    [docs]: { product: "internal-documents", clients: ["docs-web"] },
    [factory]: { product: "factory", clients: ["factory-web"] },
  });
  const roles = { ai: "administrator", drone: "administrator", portal: "administrator", "internal-documents": "administrator" };
  const admin = w.person("auth0|ai-admin", roles), other = w.person("auth0|other-admin", roles);
  const at = { who: admin, client: aiClient, audience: ai, session };
  // The name in the ID token of the newest Onesa AI sign-in.
  let name = "no-sign-in-has-a-name-yet";
  const signIn = async (changes, options) => {
    const answer = await w.signIn({ ...at, ...changes }, options);
    name = answer.idClaims[claim] ?? name;
    return answer;
  };
  // What the AI server sends: Auth0 names no session, the server names its own sign-in.
  const renew = ({ body, sent = name, ...changes } = {}) => w.renew({ ...at, session: undefined,
    body: body ?? { grant_type: "refresh_token", onesa_product: "ai", onesa_session: sent }, ...changes });
  const kept = async changes => {
    const answer = await renew(changes);
    assert.deepEqual(answer.denials, [], JSON.stringify(changes));
    assert.equal(w.logs.at(-1), lines.kept);
    return answer;
  };
  const refused = async (changes, line = lines.missing) => {
    const before = w.logs.length, answer = await renew(changes);
    assert.equal(answer.denials.length, 1, JSON.stringify(changes));
    assert.deepEqual([answer.claims, answer.idClaims], [{}, {}]);
    assert.deepEqual(w.logs.slice(before), line ? [line] : []);
  };
  const decisions = () => w.requests.filter(request => request.path === "/internal/decision").map(request => request.body);
  const age = milliseconds => w.store.run("UPDATE staff_factor_sessions SET verified_at=?", Date.now() - milliseconds);
  const remembered = who => w.store.one("SELECT count(*) AS n FROM staff_factor_sessions WHERE id=?", who.id).n;
  return { ...w, admin, other, at, signIn, renew, kept, refused, decisions, age, remembered, name: () => name };
}
// A step-up asks for a code even where one is remembered.
const newCodeElsewhere = { client: "docs-web", audience: docs, acr: ["http://schemas.openid.net/pape/policies/2007/06/multi-factor"] };
// After access was withdrawn, the earlier sign-in stays out for good. A new code
// in the same browser session, for any product, helps only the sign-in it is for.
async function startsAgain(w, changes = {}) {
  const earlier = w.name();
  await w.refused({ sent: earlier, ...changes });
  await w.signIn(newCodeElsewhere);
  await w.refused({ sent: earlier, ...changes });
  await w.signIn();
  assert.notEqual(w.name(), earlier);
  await w.refused({ sent: earlier, ...changes });
  await w.kept(changes);
}

test("Onesa AI's server names its own sign-in, and the administrator's code counts for eight hours from its real time", async t => {
  const w = world(t);
  const signedIn = await w.signIn();
  // The ID token carries exactly the name Identity remembered the code under:
  // a new one for each sign-in, never the browser session itself.
  assert.deepEqual(Object.keys(signedIn.idClaims), [claim]);
  const name = signedIn.idClaims[claim];
  assert.match(name, /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
  assert.equal(Object.hasOwn(signedIn.claims, claim), false, "the access token does not carry it");
  assert.equal(w.requests.at(-1).body.session, session);
  assert.equal(w.requests.at(-1).body.renewalSession, name);
  assert.deepEqual(w.store.all("SELECT session_hash FROM staff_factor_sessions").map(row => row.session_hash).sort(),
    [session, name].map(value => digest("auth0-session:" + value)).sort(), "only hashes are stored");
  const mfaTime = signedIn.claims[ns + "mfa_time"];
  for (let renewal = 0; renewal < 3; renewal += 1) {
    const { claims, idClaims } = await w.kept({ sent: name });
    assert.deepEqual(claims, { [ns + "mfa_time"]: mfaTime, [ns + "user_id"]: w.admin.id,
      [ns + "products"]: ["ai"], [ns + "roles"]: ["administrator"] });
    assert.deepEqual(idClaims, {}, "a renewal names nothing again");
    assert.equal(w.decisions().at(-1).session, name);
  }
  assert.equal(Math.floor(w.store.one("SELECT verified_at FROM staff_factor_sessions").verified_at / 1000), mfaTime, "a renewal moves nothing");
  w.age(eightHours - 60000);
  await w.kept();
  w.age(eightHours + 1000);
  await w.refused();
  // The log uses fixed words only.
  assert.ok(w.logs.length && w.logs.every(line => Object.values(lines).includes(line)));
});

test("a second sign-in to Onesa AI in the same browser session asks for the code again", async t => {
  const w = world(t);
  await w.signIn();
  await w.kept();
  // Signed out of Onesa AI, but Auth0 still has the session: no code, no way in.
  const again = await w.begin(w.at);
  assert.ok(again.address, "the code page opens");
  assert.deepEqual([again.claims, again.idClaims, again.denials], [{}, {}, []]);
  assert.match((await w.open(again)).html, /name="code"/);
  assert.equal((await again.finish()).denials.length, 1);
  // A code entered for another product does not open Onesa AI either.
  await w.signIn({ client: "docs-web", audience: docs, session: "session-with-a-code-for-documents" });
  assert.ok((await w.begin({ ...w.at, session: "session-with-a-code-for-documents" })).address);
  // Other products reuse a remembered code at a sign-in, as before.
  for (const [client, audience] of [["docs-web", docs], ["drone-web", drone]]) {
    const reused = await w.begin({ ...w.at, client, audience });
    assert.equal(reused.address, null);
    assert.ok(reused.claims[ns + "mfa_time"]);
  }
});

test("a renewal without the right name gives nothing, and is refused as before", async t => {
  const w = world(t);
  await w.signIn();
  const name = w.name();
  const wrong = [undefined, null, "", "short77", "a".repeat(513), 7, true, [name], { id: name },
    name + " ", name + "\n", "\t" + name, name + "\u0000", "two words of a session"];
  for (const onesa_session of wrong)
    await w.refused({ body: { grant_type: "refresh_token", onesa_product: "ai", onesa_session } }, lines.absent);
  assert.ok(w.decisions().slice(-wrong.length).every(body => !Object.hasOwn(body, "session")));
  // A well-formed name of no session, the ID token's sid, or another person's session.
  await w.refused({ sent: "session-that-nobody-has" });
  await w.refused({ sent: "a".repeat(512) });
  await w.refused({ sent: sid });
  await w.refused({ who: w.other });
  // The right value in the wrong place, or without the product beside it.
  await w.refused({ body: { session: name, sid: name, onesa_product: "ai" } }, lines.absent);
  await w.refused({ body: { onesa_session: name } }, lines.absent);
  await w.refused({ body: { onesa_session: name, onesa_product: "drone" } }, lines.absent);
  await w.refused({ body: {}, query: { onesa_session: name, onesa_product: "ai" } }, lines.absent);
  // What Auth0 names itself always wins over what the client sends.
  await w.refused({ session: "another-session-named-by-auth0" }, lines.named);
  await w.refused({ session: "short" }, lines.absent);
  await w.kept();
});

test("only Onesa AI's confidential client may name a session, and only for Onesa AI", async t => {
  const w = world(t);
  await w.signIn();
  await w.refused({ client: phoneClient }, lines.absent);                 // public, though registered for the same API
  assert.ok(!Object.hasOwn(w.decisions().at(-1), "session"));
  await w.refused({ client: "drone-web", audience: drone }, lines.absent); // opted in, but not on the list
  assert.ok(!Object.hasOwn(w.decisions().at(-1), "session"));
  await w.refused({ audience: drone }, lines.absent);                      // the right client for other products
  await w.refused({ audience: portal }, lines.absent);
  // On a sign-in the field means nothing: a browser cannot name its session.
  const fields = { onesa_session: w.name(), onesa_product: "ai" };
  const signIn = await w.begin({ ...w.at, session: undefined, query: fields, body: fields });
  assert.ok(signIn.address, "the code page opens");
  assert.ok(!Object.hasOwn(w.decisions().at(-1), "session"));
  // No other client or product gets the claim, and neither does a sign-in without a code.
  assert.deepEqual((await w.signIn({ client: phoneClient })).idClaims, {});
  assert.ok(!Object.hasOwn(w.requests.at(-1).body, "renewalSession"));
  for (const [client, audience] of [["docs-web", docs], ["drone-web", drone], [aiClient, drone], [aiClient, portal], ["portal-web", portal]]) {
    assert.deepEqual((await w.signIn({ client, audience, session: "session-for-" + client + audience })).idClaims, {});
    assert.ok(!Object.hasOwn(w.requests.at(-1).body, "renewalSession"));
  }
  const user = w.person("auth0|ai-user", { ai: "user" });
  const ordinary = await w.begin({ ...w.at, who: user });
  assert.deepEqual([ordinary.address, ordinary.denials, ordinary.idClaims], [null, [], {}]);
  assert.deepEqual(ordinary.claims[ns + "roles"], ["user"]);
  // An ordinary user's renewal needs no name and logs nothing.
  const logged = w.logs.length;
  assert.deepEqual((await w.renew({ who: user, body: { grant_type: "refresh_token", onesa_product: "ai" } })).denials, []);
  assert.equal(w.logs.length, logged);
});

test("without factorSession on the entry nothing is remembered and nothing is kept", async t => {
  const w = world(t, { factorSession: false });
  // The name still travels, so the log shows that it arrives before the switch.
  assert.ok((await w.signIn()).idClaims[claim]);
  assert.equal(w.remembered(w.admin), 0);
  await w.refused();
});

test("a password changed after the code ends the renewals; one changed before does not", async t => {
  const w = world(t);
  await w.signIn();
  w.age(3600 * 1000);
  const code = w.store.one("SELECT verified_at FROM staff_factor_sessions").verified_at;
  const changed = offset => ({ passwordReset: new Date(code + offset).toISOString() });
  await w.kept(changed(-86400000));
  await w.kept(changed(-1000));
  await w.kept({ passwordReset: "not a date" });
  await w.refused(changed(1000));
  await w.refused(changed(1800 * 1000));
  // A new code after the change starts again, for its own sign-in only. That
  // also holds if Auth0 keeps the same browser session across the change.
  await startsAgain(w, changed(1800 * 1000));
  // Other products keep their own rule: a session Auth0 names, no password check.
  const elsewhere = { client: "drone-web", audience: drone, session: "session-of-the-drone-sign-in" };
  await w.signIn(elsewhere);
  const other = await w.renew({ ...elsewhere, body: {}, ...changed(eightHours) });
  assert.deepEqual(other.denials, []);
});

const reset = (w, who, by) => w.store.resetAuthenticator(by.id, who.id, w.store.one("SELECT revision FROM accounts WHERE id=?", who.id).revision);
const grant = (product, role, status) => w => w.admin.change({ kind: "grant", product, role, status });
for (const [name, withdraw, restore] of [
  ["a suspended account that is restored", w => w.admin.change({ kind: "status", status: "suspended" }),
    w => w.admin.change({ kind: "status", status: "active" })],
  ["a role that is removed and given back", grant("ai", "administrator", "revoked"), grant("ai", "administrator", "active")],
  ["a role that is reduced and given back", grant("ai", "user", "active"), grant("ai", "administrator", "active")],
  ["an authenticator reset by an administrator", w => reset(w, w.admin, w.other)],
  ["a product administrator role that is revoked", w => {
    w.store.run("INSERT INTO product_administrators(id,product,status) VALUES(?,'factory','active')", w.admin.id);
    assert.equal(w.remembered(w.admin), 2);
    w.store.run("UPDATE product_administrators SET status='revoked' WHERE id=?", w.admin.id);
  }],
  ["an administrator request that is revoked", w => w.store.audit("operator:test", "product-administrator-request", w.admin.id,
    { product: "factory", status: "revoked" })],
  ["Sign out everywhere", w => {
    w.store.run("INSERT INTO sessions VALUES(?,?,'csrf',?,?)", digest("account-cookie"), w.admin.id, Date.now() + 600000, Date.now());
    return w.call("/account/sign-out-everywhere", "POST", "csrf=csrf", { cookie: "__Host-onesa-session=account-cookie", origin });
  }],
]) test(name + " needs a new code", async t => {
  const w = world(t);
  await w.signIn({ who: w.other, session: "session-of-the-other-admin" });
  await w.signIn();
  await w.kept();
  await withdraw(w);
  assert.equal(w.remembered(w.admin), 0);
  assert.equal(w.remembered(w.other), 2, "nobody else is affected");
  // Nothing was renewed in between; the old code is still worth nothing.
  restore?.(w);
  await startsAgain(w);
});

test("a removed role and a suspended account are refused before any code is looked at", async t => {
  for (const [name, withdraw] of Object.entries({ role: grant("ai", "administrator", "revoked"),
    account: w => w.admin.change({ kind: "status", status: "suspended" }) }))
    await t.test(name, async sub => {
      const w = world(sub);
      await w.signIn();
      withdraw(w);
      await w.refused({}, null);
    });
});

test("replacing one's own authenticator ends every sign-in that counts on an earlier code", async t => {
  const w = world(t);
  await w.signIn();
  await w.kept();
  // Account security: a fresh code from the current app, then one from the new app.
  const authenticator = accountAuthenticator(w.store, Buffer.alloc(32, 7));
  w.store.run("INSERT INTO sessions VALUES('account-session',?,'csrf',?,?)", w.admin.id, Date.now() + 600000, Date.now());
  const token = authenticator.startReplacement("account-session", w.admin.id, "/account", Date.now());
  assert.equal(w.remembered(w.admin), 2, "starting changes nothing");
  const { setupKey } = authenticator.view(token, "account-session", w.admin.id, Date.now());
  const key = Buffer.from(Array.from(setupKey, char => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(char)
    .toString(2).padStart(5, "0")).join("").match(/[01]{8}/g).map(value => parseInt(value, 2)));
  assert.equal(authenticator.verify(token, "account-session", w.admin.id,
    authenticatorCode(key, Math.floor(Date.now() / 30000)), Date.now()).status, "verified");
  w.keys.set(w.admin.id, key);
  await startsAgain(w);
});

test("removing a trusted browser ends the sign-ins that count on an earlier code", async t => {
  const w = world(t);
  await w.signIn({ who: w.other, session: "session-of-the-other-admin" });
  await w.signIn();
  // A trusted browser: its sign-in counts from the moment it was checked.
  await w.signIn({}, { trust: true });
  await w.kept();
  const authenticator = accountAuthenticator(w.store, Buffer.alloc(32, 7));
  const [{ ref }] = authenticator.trustedBrowsers(w.admin.id, Date.now());
  assert.equal(authenticator.removeTrustedBrowser(w.other.id, ref), null);
  assert.equal(authenticator.removeTrustedBrowser(w.admin.id, "unknown"), null);
  await w.kept();
  assert.ok(authenticator.removeTrustedBrowser(w.admin.id, ref));
  assert.equal(w.remembered(w.other), 2);
  await startsAgain(w);
});

test("two people in one browser session never share a code", async t => {
  const w = world(t);
  await w.signIn();
  const first = w.name();
  await w.kept();
  await w.refused({ who: w.other });
  // Auth0 can keep one session ID when somebody else signs in in that browser.
  await w.signIn({ who: w.other });
  const second = w.name();
  await w.kept({ who: w.other });
  await w.refused({ who: w.other, sent: first });
  await w.refused({ sent: second });
  // Each sign-in counts on its own code, also on a phone approved from it.
  await w.kept({ sent: first });
  // At a sign-in only the later person's code still counts in that session.
  const documents = { client: "docs-web", audience: docs };
  assert.ok((await w.begin({ ...w.at, ...documents })).address, "the first person is asked again");
  assert.equal((await w.begin({ ...w.at, ...documents, who: w.other })).address, null);
});

test("a later code in the same browser session neither moves nor lengthens an earlier Onesa AI sign-in", async t => {
  const w = world(t);
  const mfaTime = (await w.signIn()).claims[ns + "mfa_time"] - 7 * 3600;
  w.age(7 * 3600 * 1000);
  const earlier = w.name();
  await w.signIn(newCodeElsewhere);
  await w.signIn();
  const { claims } = await w.kept({ sent: earlier });
  assert.ok(Math.abs(claims[ns + "mfa_time"] - mfaTime) <= 1);
  w.store.run("UPDATE staff_factor_sessions SET verified_at=? WHERE session_hash=?",
    Date.now() - eightHours - 1000, digest("auth0-session:" + earlier));
  await w.refused({ sent: earlier });
  await w.kept();
});

test("an existing database forgets remembered codes after the upgrade, and an older version still works with it", async t => {
  const directory = mkdtempSync(join(tmpdir(), "onesa-factor-upgrade-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, "identity.sqlite");
  const names = store => store.all("SELECT name FROM sqlite_schema WHERE type='trigger' AND name LIKE 'staff_factor_sessions_%' ORDER BY name")
    .map(row => row.name.slice("staff_factor_sessions_".length));
  // A database from before this change: the same tables without these triggers.
  const before = openStore(path);
  const all = names(before);
  assert.deepEqual(all, ["account_inactive", "administrator_revoked", "authenticator_removed", "authenticator_replaced",
    "grant_reduced", "grant_refused", "grant_removed", "request_withdrawn"]);
  for (const name of all) before.db.exec("DROP TRIGGER staff_factor_sessions_" + name);
  const account = before.register("https://auth.onesa.test/", "auth0|upgrade", "upgrade@example.test");
  before.change("test", account.id, 1, { kind: "status", status: "active" });
  const verified = Date.now() - 60000;
  before.run("INSERT INTO staff_factor_sessions VALUES('hash',?,?)", account.id, verified);
  before.db.close();
  for (let start = 0; start < 2; start += 1) {
    const store = openStore(path, { existingOnly: true });
    assert.deepEqual(names(store), all);
    assert.equal(store.one("SELECT verified_at FROM staff_factor_sessions").verified_at, verified, "starting forgets nothing");
    // What every version does with the table: write, replace, look up, tidy up.
    store.run("INSERT INTO staff_factor_sessions VALUES('hash',?,?) ON CONFLICT(session_hash) DO UPDATE SET id=excluded.id, verified_at=excluded.verified_at",
      account.id, verified);
    if (start) {
      store.change("test", account.id, 2, { kind: "status", status: "suspended" });
      assert.equal(store.one("SELECT count(*) AS n FROM staff_factor_sessions").n, 0);
    }
    store.db.close();
  }
});
