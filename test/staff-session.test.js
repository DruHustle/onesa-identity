import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { SignJWT, exportJWK, generateKeyPair } from "jose";
import { digest, platformGrant } from "../src/store.js";
import { issuer, ns, origin, signInWorld } from "./sign-in-world.js";

const portal = "https://api.portal.onesa.test", docs = "https://api.docs.onesa.test", drone = "https://api.drone.onesa.test";
const session = "Zk3-session_of-the-admins-laptop";
const eightHours = 8 * 3600 * 1000;
const mfa = "http://schemas.openid.net/pape/policies/2007/06/multi-factor";
const inactive = { active: false };
const newName = (product = "portal") => product + ":" + randomBytes(32).toString("base64url");
const auth0 = await generateKeyPair("RS256"), stranger = await generateKeyPair("RS256");
const jwk = { ...(await exportJWK(auth0.publicKey)), kid: "auth0", alg: "RS256", use: "sig" };

async function world(t, { platformAdmin = false, sharedAdminRole } = {}) {
  const w = signInWorld(t, {
    [portal]: { product: "portal", clients: ["portal-web"], ...(platformAdmin ? { platformAdmin } : {}),
      ...(sharedAdminRole ? { sharedAdminRole } : {}) },
    [docs]: { product: "internal-documents", clients: ["docs-web"] },
    [drone]: { product: "drone", clients: ["drone-web"], factorSession: true },
  });
  const policy = globalThis.fetch;
  let keysOnline = true;
  t.mock.method(globalThis, "fetch", async (url, options) => {
    if (String(url) !== issuer + ".well-known/jwks.json") return policy(url, options);
    if (!keysOnline) throw new TypeError("offline");
    return Response.json({ keys: [jwk] });
  });
  const roles = { portal: "administrator", "internal-documents": "administrator", drone: "administrator" };
  const admin = w.person("auth0|portal-admin", roles), other = w.person("auth0|other-admin", roles);
  const at = { who: admin, client: "portal-web", audience: portal, session, acr: [mfa] };
  // The access token Auth0 makes of what the rule answered.
  const token = (claims, { who = admin, client = "portal-web", audience = [portal, issuer + "userinfo"], age = 0,
    from = issuer, key = auth0.privateKey } = {}) => {
    const issued = Math.floor(Date.now() / 1000) - age;
    return new SignJWT({ azp: client, ...claims }).setProtectedHeader({ alg: "RS256", kid: "auth0" })
      .setIssuer(from).setAudience(audience).setSubject(who.subject).setIssuedAt(issued).setExpirationTime(issued + 7200).sign(key);
  };
  const post = async (body, bearer) => {
    const response = await w.call("/internal/staff-session", "POST", typeof body === "string" ? body : JSON.stringify(body),
      { "content-type": "application/json", ...(bearer === undefined ? {} : { authorization: "Bearer " + bearer }) });
    return { status: response.status, body: response.status === 200 ? await response.json() : null };
  };
  const ask = async (name, audience = portal) => {
    const { status, body } = await post({ audience, session: name });
    assert.equal(status, 200);
    return body;
  };
  const name = async (bearer, value = newName(), audience = portal) => {
    const { status, body } = await post({ audience, session: value }, bearer);
    assert.equal(status, 200);
    return { name: value, answer: body };
  };
  // A whole sign-in to Company Portal, as its server sees it.
  const signIn = async (changes, options) => {
    const { claims, trusted } = await w.signIn({ ...at, ...changes }, options);
    return { claims, trusted, bearer: await token(claims, { who: changes?.who ?? admin }) };
  };
  const start = async changes => {
    const signed = await signIn(changes);
    const named = await name(signed.bearer);
    assert.equal(named.answer.active, true);
    return { ...signed, ...named };
  };
  const rows = who => w.store.one("SELECT count(*) AS n FROM staff_factor_sessions WHERE id=?", who.id).n;
  const age = milliseconds => w.store.run("UPDATE staff_factor_sessions SET verified_at=?", Date.now() - milliseconds);
  return { ...w, admin, other, at, token, post, ask, name, signIn, start, rows, age, keys: online => { keysOnline = online; } };
}

test("Company Portal names a finished sign-in and it stands for the eight hours of its code", async t => {
  const w = await world(t);
  const { claims, name, answer } = await w.start();
  assert.deepEqual(answer, { active: true, user_id: w.admin.id, product: "portal", roles: ["administrator"], mfa_time: claims[ns + "mfa_time"] });
  assert.deepEqual(w.store.all("SELECT session_hash FROM staff_factor_sessions").map(row => row.session_hash).sort(),
    [session, name].map(value => digest("auth0-session:" + value)).sort(), "only hashes are stored");
  for (let check = 0; check < 3; check += 1) assert.deepEqual(await w.ask(name), answer, "asking moves nothing");
  // Asking needs neither Auth0 nor its keys.
  w.keys(false);
  w.age(eightHours - 60000);
  assert.equal((await w.ask(name)).active, true);
  w.age(eightHours + 1000);
  assert.deepEqual(await w.ask(name), inactive);
});

test("every Portal sign-in starts a new eight hours, also in a trusted browser", async t => {
  const w = await world(t);
  // Portal asks for a code at each sign-in, even where another tool's code is remembered.
  await w.signIn({ client: "docs-web", audience: docs, acr: [] });
  w.age(7 * 3600 * 1000);
  const first = await w.signIn({}, { trust: true });
  const morning = await w.name(first.bearer);
  assert.ok(Math.abs(Date.now() / 1000 - morning.answer.mfa_time) < 5);
  w.age(7 * 3600 * 1000);
  // Later the trusted browser passes the code step by itself, and that moment counts.
  const { trusted } = await w.signIn({ session: "another-session-of-the-laptop" }, { trust: true });
  w.age(7 * 3600 * 1000);
  const transaction = await w.begin(w.at);
  const page = await w.open(transaction, trusted);
  assert.ok(page.back, "no code is typed");
  const { claims } = await transaction.finish(page.back.receipt);
  const evening = await w.name(await w.token(claims));
  assert.ok(Math.abs(Date.now() / 1000 - evening.answer.mfa_time) < 5);
  // The earlier session keeps its own end.
  assert.ok(Math.abs(Date.now() / 1000 - (await w.ask(morning.name)).mfa_time - 7 * 3600) < 5);
});

test("only Auth0's signed proof of this very sign-in can name it", async t => {
  const w = await world(t);
  const { claims, bearer } = await w.signIn();
  const changed = change => ({ ...claims, ...change });
  const refusals = {
    "signed by somebody else": w.token(claims, { key: stranger.privateKey }),
    "another issuer": w.token(claims, { from: "https://other.onesa.test/" }),
    "another API": w.token(claims, { audience: docs }),
    "another application": w.token(claims, { client: "docs-web" }),
    "an old token": w.token(claims, { age: 301 }),
    "another person's token": w.token(claims, { who: w.other }),
    "another person's number": w.token(changed({ [ns + "user_id"]: w.other.id })),
    "another product": w.token(changed({ [ns + "products"]: ["internal-documents"] })),
    "two products": w.token(changed({ [ns + "products"]: ["portal", "internal-documents"] })),
    "no code": w.token(changed({ [ns + "mfa_time"]: undefined })),
    "a time without a code": w.token(changed({ [ns + "mfa_time"]: claims[ns + "mfa_time"] - 60 })),
    "a code from the future": w.token(changed({ [ns + "mfa_time"]: claims[ns + "mfa_time"] + 600 })),
    "a code from yesterday": w.token(changed({ [ns + "mfa_time"]: claims[ns + "mfa_time"] - 86400 })),
  };
  for (const [reason, value] of Object.entries(refusals)) {
    const { name, answer } = await w.name(await value);
    assert.deepEqual(answer, inactive, reason);
    assert.deepEqual(await w.ask(name), inactive, reason);
  }
  for (const value of ["", "x", "a.b", "a.b.c", "a.b.c.d", "x".repeat(17000)])
    assert.deepEqual((await w.post({ audience: portal, session: newName() }, value)).body, inactive);
  assert.equal(w.rows(w.admin), 1, "nothing was remembered");
  assert.equal((await w.name(bearer)).answer.active, true, "the real one works");
  // An earlier code of the same person does not stand in for the token's own.
  w.age(60000);
  assert.deepEqual((await w.name(bearer)).answer, inactive);
});

test("the role is read afresh each time, whatever is still remembered", async t => {
  const w = await world(t);
  const { name } = await w.start();
  w.store.db.exec("DROP TRIGGER staff_factor_sessions_grant_reduced; DROP TRIGGER staff_factor_sessions_account_inactive");
  w.admin.change({ kind: "grant", product: "portal", role: "viewer", status: "active" });
  assert.deepEqual((await w.ask(name)).roles, ["viewer"]);
  w.admin.change({ kind: "grant", product: "portal", role: "viewer", status: "revoked" });
  assert.equal(w.rows(w.admin), 2);
  assert.deepEqual(await w.ask(name), inactive);
  w.admin.change({ kind: "grant", product: "portal", role: "administrator", status: "active" });
  assert.equal((await w.ask(name)).active, true);
  w.admin.change({ kind: "status", status: "suspended" });
  assert.equal(w.rows(w.admin), 2);
  assert.deepEqual(await w.ask(name), inactive);
});

test("a name is one tool's own random value, written once", async t => {
  const w = await world(t);
  const { name, bearer } = await w.start();
  const second = await w.signIn({ who: w.other, session: "session-of-the-other-admin" });
  assert.deepEqual((await w.name(second.bearer, name)).answer, inactive, "a name in use is never handed over");
  assert.deepEqual((await w.name(bearer, name)).answer, inactive);
  assert.equal((await w.ask(name)).user_id, w.admin.id);
  // The browser session itself, or a badly formed name, is no name.
  for (const value of [session, "portal:" + session, newName("internal-documents"), newName("drone"), "portal:", name + "x",
    name.slice(0, -1), " " + name, name + "\n", name.toUpperCase(), "", null, undefined, 7, [name], { name }]) {
    assert.deepEqual((await w.post({ audience: portal, session: value }, bearer)).body, inactive, String(value));
    assert.deepEqual((await w.post({ audience: portal, session: value })).body, inactive, String(value));
  }
  assert.deepEqual(await w.ask(newName()), inactive, "a name nobody has");
  assert.deepEqual(await w.ask(name, docs), inactive, "another tool");
  for (const audience of ["https://unknown.onesa.test", "", null, undefined, [portal], "__proto__"])
    assert.deepEqual((await w.post({ audience, session: name })).body, inactive);
  for (const body of ["", "{", "null", "[]", "7", '"text"']) {
    const { status, body: answer } = await w.post(body);
    assert.ok(status === 400 || JSON.stringify(answer) === JSON.stringify(inactive), body);
  }
  assert.equal((await w.call("/internal/staff-session")).status === 200, false, "GET answers nothing");
});

test("a customer product cannot name a sign-in, even one that shares codes", async t => {
  const w = await world(t);
  const { claims } = await w.signIn({ client: "drone-web", audience: drone, acr: [] });
  const bearer = await w.token(claims, { client: "drone-web", audience: drone });
  assert.deepEqual((await w.name(bearer, newName("drone"), drone)).answer, inactive);
  assert.equal(w.rows(w.admin), 1);
});

test("a platform administrator verifies at every sign-in, so none is kept", async t => {
  const w = await world(t, { platformAdmin: true });
  w.store.run("INSERT INTO grants VALUES(?,?,'administrator','active')", w.admin.id, platformGrant);
  const { bearer, claims } = await w.signIn();
  assert.ok(claims[ns + "mfa_time"]);
  assert.deepEqual((await w.name(bearer)).answer, inactive);
});

const grant = (product, role, status) => w => w.admin.change({ kind: "grant", product, role, status });
for (const [reason, withdraw, restore] of [
  ["a suspended account that is restored", w => w.admin.change({ kind: "status", status: "suspended" }),
    w => w.admin.change({ kind: "status", status: "active" })],
  ["a Portal role that is removed and given back", grant("portal", "administrator", "revoked"), grant("portal", "administrator", "active")],
  ["a Portal role that is changed and given back", grant("portal", "viewer", "active"), grant("portal", "administrator", "active")],
  ["an authenticator reset by an administrator", w => w.store.resetAuthenticator(w.other.id, w.admin.id,
    w.store.one("SELECT revision FROM accounts WHERE id=?", w.admin.id).revision)],
  ["Sign out everywhere", w => {
    w.store.run("INSERT INTO sessions VALUES(?,?,'csrf',?,?)", digest("account-cookie"), w.admin.id, Date.now() + 600000, Date.now());
    return w.call("/account/sign-out-everywhere", "POST", "csrf=csrf", { cookie: "__Host-onesa-session=account-cookie", origin });
  }],
]) test(reason + " ends the Portal session for good", async t => {
  const w = await world(t);
  const other = await w.start({ who: w.other, session: "session-of-the-other-admin" });
  const { name, bearer } = await w.start();
  await withdraw(w);
  assert.deepEqual(await w.ask(name), inactive);
  assert.equal((await w.ask(other.name)).active, true, "nobody else is affected");
  restore?.(w);
  assert.deepEqual(await w.ask(name), inactive);
  // Neither the old token nor a new code in the same browser brings it back.
  assert.deepEqual((await w.name(bearer)).answer, inactive);
  w.store.run("UPDATE staff_factor_sessions SET verified_at=verified_at-10000");
  const again = await w.start();
  assert.deepEqual(await w.ask(name), inactive);
  assert.equal((await w.ask(again.name)).active, true);
});

for (const [reason, withdraw, restore] of [
  ["removed", [{ kind: "grant", role: "administrator", status: "revoked" }], [{ kind: "grant", role: "administrator", status: "active" }]],
  ["lowered", [{ kind: "grant", role: "viewer", status: "active" }], [{ kind: "product-administrator", status: "active" }, "portal"]],
]) test(`a role that came from a registration and is ${reason} ends for good too`, async t => {
  const w = await world(t, { sharedAdminRole: "administrator" });
  w.other.change({ kind: "grant", product: "identity", role: "administrator", status: "active" });
  const lead = w.person("auth0|registered-lead", {});
  w.store.requestRegistration(lead.id, "admin");
  const decide = (operation, scope) => w.store.change(w.other.id, lead.id,
    w.store.one("SELECT revision FROM accounts WHERE id=?", lead.id).revision, { product: "portal", ...operation }, scope);
  decide({ kind: "registration", tier: "admin", status: "active" });
  const { name, answer } = await w.start({ who: lead });
  assert.deepEqual(answer.roles, ["administrator"]);
  assert.equal(w.store.one("SELECT 1 FROM grants WHERE id=? AND product='portal'", lead.id), undefined);
  // Another product, asked for or given, takes nothing away.
  w.store.requestAccess(lead.id, "farmer");
  lead.change({ kind: "grant", product: "drone", role: "administrator", status: "active" });
  assert.equal((await w.ask(name)).active, true);
  // Nobody asks while the role is gone, as with a closed laptop.
  decide(...withdraw);
  assert.equal(w.rows(lead), 0);
  decide(...restore);
  assert.deepEqual(await w.ask(name), inactive);
  assert.deepEqual((await w.start({ who: lead })).answer.roles, ["administrator"]);
});

test("the next code step after a changed password ends sign-ins from before the change", async t => {
  const w = await world(t);
  const before = await w.start();
  const other = await w.start({ who: w.other, session: "session-of-the-other-admin" });
  w.age(3600 * 1000);
  // Changed before that sign-in: nothing ends.
  await w.signIn({ session: "a-second-browser", passwordReset: new Date(Date.now() - 2 * 3600 * 1000).toISOString() });
  assert.equal((await w.ask(before.name)).active, true);
  // Changed after it.
  await w.signIn({ session: "a-third-browser", passwordReset: new Date(Date.now() - 1800 * 1000).toISOString() });
  assert.deepEqual(await w.ask(before.name), inactive);
  assert.equal((await w.ask(other.name)).active, true);
});

test("when Auth0's keys cannot be read, a new sign-in is not named", async t => {
  const w = await world(t);
  const { bearer } = await w.signIn();
  w.keys(false);
  assert.deepEqual((await w.name(bearer)).answer, inactive);
});
