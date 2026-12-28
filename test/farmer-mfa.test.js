import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openStore, secret } from "../src/store.js";
import { accountAuthenticator, authenticatorCode } from "../src/authenticator.js";
import { createApp } from "../src/web.js";
import canonicalPolicy from "../auth0/post-login.cjs";

// The release review can run this same contract against an exact captured live
// Action overlay without replacing the repository's independently tested policy.
const policy = process.env.FARMER_MFA_POLICY_FILE
  ? createRequire(import.meta.url)(process.env.FARMER_MFA_POLICY_FILE) : canonicalPolicy;
const mfaAcr = "http://schemas.openid.net/pape/policies/2007/06/multi-factor";
const purpose = "farmer-sensitive-mfa";
const ns = "https://onesa.eu/claims/";
const factorPath = "/account/pasofi-authenticator";
const audience = "https://api.farmer.onesa.test";
const callback = "https://farmer.onesa.test/callback";

function fixture(t, { existing = true, product = "farmer" } = {}) {
  let now = Date.UTC(2026, 10, 30, 18);
  t.mock.method(Date, "now", () => now);
  const store = openStore(":memory:");
  t.after(() => store.db.close());
  const env = {
    origin: "https://account.onesa.test", issuer: "https://auth.onesa.test/",
    clientId: "account-client", policyKey: "synthetic-policy-key",
    authenticatorKey: Buffer.alloc(32, 7),
    resources: new Map([[audience, { product, clients: ["farmer-web", "farmer-native"],
      enrollmentCallbacks: [{ client: "farmer-web", redirectUri: callback }] }]]),
  };
  const subject = "auth0|farmer-factor";
  const actor = existing ? store.register(env.issuer, subject, "farmer@example.test", "", "user", product) : null;
  const app = createApp(store, env, {});
  const call = (path, method = "GET", body, headers = {}) =>
    app(new Request(env.origin + path, { method, body, headers }));
  const requests = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(new URL(url).origin, env.origin);
    assert.equal(options.redirect, "error");
    requests.push({ path: new URL(url).pathname, body: JSON.parse(options.body) });
    return call(new URL(url).pathname, options.method, options.body, options.headers);
  });
  const internal = (phase, values = {}) => call("/internal/pasofi-authenticator/" + phase, "POST",
    JSON.stringify({ subject, clientId: "farmer-web", audience, purpose, nonce: "N".repeat(43), ...values }),
    { authorization: "Bearer " + env.policyKey });
  function flow() {
    const claims = {}, idClaims = {}, denials = [], redirects = [];
    const event = {
      transaction: { protocol: "oidc-basic-profile", redirect_uri: callback,
        prompt: ["login"], acr_values: [mfaAcr], metadata: {} },
      request: { query: { max_age: "0", nonce: "N".repeat(43) } },
      user: { user_id: subject, email: "farmer@example.test", email_verified: true },
      client: { client_id: "farmer-web" }, resource_server: { identifier: audience },
      authentication: { methods: [{ name: "pwd", timestamp: new Date(now).toISOString() }] },
      secrets: { POLICY_ORIGIN: env.origin, POLICY_URL: env.origin + "/internal/decision", POLICY_KEY: env.policyKey },
    };
    const api = {
      access: { deny: reason => denials.push(reason) },
      accessToken: { setCustomClaim: (key, value) => { claims[key] = value; } },
      idToken: { setCustomClaim: (key, value) => { idClaims[key] = value; } },
      transaction: { setMetadata: (key, value) => {
        assert.ok(["string", "number", "boolean"].includes(typeof value));
        event.transaction.metadata[key] = value;
      } },
      redirect: { canRedirect: () => true, sendUserTo: (url, options) => redirects.push({ url, options }) },
    };
    return { event, api, claims, idClaims, denials, redirects,
      execute: () => policy.onExecutePostLogin(event, api),
      continue: (state, receipt) => {
        // Auth0 replaces the request query on resumption. No browser-returned
        // nonce or max_age may substitute for the original transaction binding.
        event.request = { query: { state, ...(receipt ? { onesa_browser_receipt: receipt } : {}) } };
        return policy.onContinuePostLogin(event, api);
      } };
  }
  return { store, env, actor, subject, requests, call, internal, flow,
    advance: ms => { now += ms; }, now: () => now };
}

async function begin(f, flow) {
  await flow.execute();
  assert.deepEqual(flow.denials, []);
  assert.deepEqual(flow.claims, {});
  assert.equal(flow.redirects.length, 1, "an explicit Farmer step-up must start a real local factor");
  const { url, options } = flow.redirects[0];
  assert.equal(url, f.env.origin + factorPath);
  const state = secret();
  const bound = await f.call(factorPath + "?ticket=" + options.query.ticket + "&state=" + state);
  assert.equal(bound.status, 303);
  assert.equal(bound.headers.get("referrer-policy"), "no-referrer");
  const headers = { cookie: bound.headers.getSetCookie()[0].split(";")[0], origin: f.env.origin };
  const response = await f.call(factorPath, "GET", undefined, headers);
  const html = await response.text();
  return { state, headers, response, html,
    csrf: html.match(/name="csrf" value="([^"]+)"/)?.[1] };
}

function setupKey(html) {
  const encoded = html.match(/aria-label="Authenticator setup key">([A-Z2-7 ]+)</)?.[1]?.replaceAll(" ", "");
  assert.ok(encoded, "first enrollment is shown only after a fresh primary password sign-in");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...encoded].map(char => alphabet.indexOf(char).toString(2).padStart(5, "0")).join("");
  return Buffer.from(bits.match(/[01]{8}/g).map(value => parseInt(value, 2)));
}

// The one-time receipt in the address that leads this browser back to Auth0.
const receiptOf = html => html.match(/\/continue\?state=[\w-]+&amp;onesa_browser_receipt=([\w-]{43})"/)?.[1];
async function verify(f, started, key, extraHeaders = {}) {
  const code = authenticatorCode(key, Math.floor(f.now() / 30000));
  return f.call(factorPath, "POST", new URLSearchParams({ csrf: started.csrf, code }).toString(),
    { ...started.headers, ...extraHeaders });
}

test("existing Farmer access completes a fresh local factor and keeps its stable ordinary role", async t => {
  const f = fixture(t), flow = f.flow();
  const before = f.store.one("SELECT * FROM grants WHERE id=? AND product='farmer'", f.actor.id);
  const started = await begin(f, flow);
  assert.equal(started.response.status, 200);
  assert.match(started.html, /Onesa Farmer/);
  assert.doesNotMatch(started.html, /PasoFi|administrator sign-in/);
  const key = setupKey(started.html);
  assert.equal((await verify(f, started, key, { origin: "https://untrusted.test" })).status, 403);
  const checked = await verify(f, started, key);
  assert.equal(checked.status, 200);
  const returned = await checked.text();
  assert.match(returned, /Continue to Onesa Farmer/);
  const receipt = receiptOf(returned);
  assert.ok(receipt);
  // Another browser that knows only the state gets nothing.
  await flow.continue(started.state);
  assert.equal(flow.denials.splice(0).length, 1);
  assert.deepEqual(flow.claims, {});
  await flow.continue(started.state, receipt);
  assert.deepEqual(flow.denials, []);
  assert.deepEqual(flow.claims, {
    [ns + "user_id"]: f.actor.id, [ns + "products"]: ["farmer"], [ns + "roles"]: ["user"],
    [ns + "mfa_time"]: Math.floor(f.now() / 1000),
  });
  assert.deepEqual(f.store.one("SELECT * FROM grants WHERE id=? AND product='farmer'", f.actor.id), before);
  const audit = f.store.one("SELECT detail FROM audit WHERE action='authenticator-enrolled' AND target=?", f.actor.id);
  assert.deepEqual(JSON.parse(audit.detail), { product: "farmer" });
  assert.equal((await f.internal("finish", { state: started.state, browserReceipt: receipt })).status, 403, "proof is consumed exactly once");

  const next = f.flow();
  next.event.authentication.methods.push({ name: "mfa", timestamp: new Date(f.now()).toISOString() });
  const again = await begin(f, next);
  assert.doesNotMatch(again.html, /Authenticator setup key/);
  assert.equal((await verify(f, again, key)).status, 400, "the just-consumed TOTP counter cannot be reused");
  f.advance(30000);
  const verified = await verify(f, again, key);
  assert.equal(verified.status, 200);
  // Only the preserved server-side intent is available on continuation.
  next.event.transaction.acr_values = [];
  await next.continue(again.state, receiptOf(await verified.text()));
  assert.equal(next.claims[ns + "mfa_time"], Math.floor(f.now() / 1000));
  assert.deepEqual(next.denials, []);
});

test("Farmer step-up cannot enroll an unknown account or recreate absent, removed or suspended access", async t => {
  for (const state of ["unknown", "absent", "revoked", "suspended", "wrong-client"]) await t.test(state, async sub => {
    const f = fixture(sub, { existing: state !== "unknown" });
    if (state === "absent") f.store.run("DELETE FROM grants WHERE id=? AND product='farmer'", f.actor.id);
    if (state === "revoked") f.store.run("UPDATE grants SET status='revoked' WHERE id=? AND product='farmer'", f.actor.id);
    if (state === "suspended") f.store.run("UPDATE accounts SET status='suspended' WHERE id=?", f.actor.id);
    const before = ["accounts", "links", "grants", "audit"].map(table => f.store.all("SELECT * FROM " + table));
    const flow = f.flow();
    if (state === "wrong-client") flow.event.client.client_id = "unregistered-client";
    // A different verified contact must not mutate even an existing account in
    // this sensitive flow; authorization is from the exact issuer/subject.
    flow.event.user.email = "changed@example.test";
    await flow.execute();
    assert.equal(flow.denials.length, 1);
    assert.deepEqual(flow.claims, {});
    assert.deepEqual(flow.redirects, []);
    assert.deepEqual(["accounts", "links", "grants", "audit"].map(table => f.store.all("SELECT * FROM " + table)), before);
    assert.equal(f.store.one("SELECT count(*) AS n FROM pasofi_authenticator_flows").n, 0);
    assert.equal(f.requests[0].body.authenticationIntent, purpose);
  });
});

test("malformed explicit Farmer requests fail before a factor or product enrollment", async t => {
  const mutations = {
    "missing original nonce": flow => { delete flow.event.request.query.nonce; },
    "short nonce": flow => { flow.event.request.query.nonce = "short"; },
    "array nonce": flow => { flow.event.request.query.nonce = ["N".repeat(43)]; },
    "missing max_age": flow => { delete flow.event.request.query.max_age; },
    "nonzero max_age": flow => { flow.event.request.query.max_age = "300"; },
    "missing login prompt": flow => { flow.event.transaction.prompt = []; },
    "silent prompt": flow => { flow.event.transaction.prompt = ["login", "none"]; },
    "implicit flow": flow => { flow.event.transaction.protocol = "oidc-implicit-profile"; },
    "Portal operation URN": flow => { flow.event.transaction.acr_values.push("urn:onesa:authentication:operation-mfa"); },
    "missing provider metadata API": flow => { delete flow.api.transaction; },
    "redirect unavailable": flow => { flow.api.redirect.canRedirect = () => false; },
  };
  for (const [name, change] of Object.entries(mutations)) await t.test(name, async sub => {
    const f = fixture(sub), flow = f.flow();
    change(flow);
    const audit = f.store.all("SELECT * FROM audit");
    await flow.execute();
    assert.equal(flow.denials.length, 1);
    assert.deepEqual(flow.claims, {});
    assert.deepEqual(flow.redirects, []);
    assert.equal(f.requests.filter(request => request.path.endsWith("/start")).length, 0);
    assert.deepEqual(f.store.all("SELECT * FROM audit"), audit);
    // The same incomplete request cannot fall back to ordinary enrollment.
    f.store.run("DELETE FROM grants WHERE id=? AND product='farmer'", f.actor.id);
    const again = f.flow();
    change(again);
    await again.execute();
    assert.equal(again.denials.length, 1);
    assert.equal(f.store.one("SELECT count(*) AS n FROM grants WHERE id=?", f.actor.id).n, 0);
  });
});

test("abandoning or resuming without a completed local factor never supplies MFA", async t => {
  const f = fixture(t), flow = f.flow();
  flow.event.authentication.methods.push({ name: "mfa", timestamp: new Date(f.now()).toISOString() });
  const started = await begin(f, flow);
  // Closing the factor page or returning to /continue has no verified receipt.
  await flow.continue(started.state);
  assert.equal(flow.denials.length, 1);
  assert.deepEqual(flow.claims, {});
  assert.equal(f.store.one("SELECT verified_at FROM pasofi_authenticator_flows").verified_at, null);
  assert.equal(f.store.one("SELECT count(*) AS n FROM account_authenticators").n, 0);
});

test("verified Farmer proof is bound to purpose, original nonce, account, client, audience and provider state", async t => {
  const f = fixture(t), flow = f.flow(), started = await begin(f, flow);
  const browserReceipt = receiptOf(await (await verify(f, started, setupKey(started.html))).text());
  assert.ok(browserReceipt);
  const other = f.store.register(f.env.issuer, "auth0|other-farmer", "other@example.test", "", "user", "farmer");
  assert.notEqual(other.id, f.actor.id);
  const otherAudience = "https://another-farmer-api.onesa.test";
  f.env.resources.set(otherAudience, { product: "farmer", clients: ["farmer-web"] });
  for (const changed of [
    { nonce: "X".repeat(43) }, { nonce: undefined }, { purpose: "other-purpose" },
    { purpose: undefined, nonce: undefined }, { subject: "auth0|other-farmer" },
    { clientId: "farmer-native" }, { audience: otherAudience }, { state: secret() },
    { receipt: "R".repeat(43) }, { browserReceipt: "R".repeat(43) }, { browserReceipt: undefined },
  ]) {
    assert.equal((await f.internal("finish", { state: started.state, browserReceipt, ...changed })).status, 403);
    assert.equal(f.store.one("SELECT count(*) AS n FROM pasofi_authenticator_flows").n, 1,
      "a mismatched caller must not consume the original proof");
  }
  assert.equal((await f.internal("finish", { state: started.state, browserReceipt })).status, 200);
  assert.equal((await f.internal("finish", { state: started.state, browserReceipt })).status, 403);
});

test("Farmer continuation requires intact original metadata and an unexpired verified flow", async t => {
  for (const failure of ["purpose", "nonce", "started", "future", "expired"]) await t.test(failure, async sub => {
    const f = fixture(sub), flow = f.flow(), started = await begin(f, flow);
    const receipt = receiptOf(await (await verify(f, started, setupKey(started.html))).text());
    assert.ok(receipt);
    const metadata = flow.event.transaction.metadata;
    if (failure === "purpose") delete metadata.onesa_farmer_mfa_purpose;
    if (failure === "nonce") metadata.onesa_farmer_mfa_nonce = "W".repeat(43);
    if (failure === "started") delete metadata.onesa_farmer_mfa_started;
    if (failure === "future") metadata.onesa_farmer_mfa_started = f.now() + 1;
    if (failure === "expired") f.advance(300000);
    await flow.continue(started.state, receipt);
    assert.equal(flow.denials.length, 1);
    assert.deepEqual(flow.claims, {});
  });
});

test("Farmer grant removal, suspension and client removal after verification block both finish and issuance", async t => {
  for (const change of ["grant", "account", "client"]) await t.test(change, async sub => {
    const f = fixture(sub), flow = f.flow(), started = await begin(f, flow);
    const receipt = receiptOf(await (await verify(f, started, setupKey(started.html))).text());
    assert.ok(receipt);
    if (change === "grant") f.store.run("UPDATE grants SET status='revoked' WHERE id=? AND product='farmer'", f.actor.id);
    if (change === "account") f.store.run("UPDATE accounts SET status='suspended' WHERE id=?", f.actor.id);
    if (change === "client") f.env.resources.get(audience).clients = ["farmer-native"];
    assert.equal((await f.internal("finish", { state: started.state, browserReceipt: receipt })).status, 403);
    await flow.continue(started.state, receipt);
    assert.equal(flow.denials.length, 1);
    assert.deepEqual(flow.claims, {});
  });
});

test("existing inherited and managed Farmer grants keep their normal precedence without enrollment writes", async t => {
  const f = fixture(t);
  f.store.run("DELETE FROM grants WHERE id=? AND product='farmer'", f.actor.id);
  f.store.audit("synthetic-reviewer", "shared-registration", f.actor.id, { tier: "user", status: "active" });
  const audit = f.store.all("SELECT * FROM audit");
  const flow = f.flow();
  await begin(f, flow);
  assert.equal(f.store.one("SELECT count(*) AS n FROM grants WHERE id=? AND product='farmer'", f.actor.id).n, 0);
  assert.deepEqual(f.store.all("SELECT * FROM audit"), audit);
  f.store.run("INSERT INTO grants VALUES(?,?,?,?)", f.actor.id, "farmer", "user", "revoked");
  assert.equal((await f.internal("start", { continuation: "state" })).status, 403,
    "explicit removal defeats inherited ordinary registration");
  f.store.run("INSERT INTO product_administrators(id,product,status) VALUES(?,?,?)", f.actor.id, "farmer", "active");
  assert.equal((await f.internal("start", { continuation: "state" })).status, 200,
    "a separately managed product administrator keeps the existing precedence");
  const decision = await f.call("/internal/decision", "POST", JSON.stringify({
    subject: f.subject, client: "farmer-web", audience, authenticationIntent: purpose,
  }), { authorization: "Bearer " + f.env.policyKey });
  assert.deepEqual((await decision.json()).roles, ["administrator"]);
  f.store.run("UPDATE product_administrators SET status='revoked' WHERE id=?", f.actor.id);
  assert.equal((await f.internal("start", { continuation: "state" })).status, 403);
});

test("missing, stale or future primary password cannot enroll a Farmer authenticator", async t => {
  for (const state of ["missing", "stale", "future"]) await t.test(state, async sub => {
    const f = fixture(sub), flow = f.flow();
    flow.event.authentication.methods = state === "missing" ? []
      : [{ name: "pwd", timestamp: new Date(f.now() + (state === "stale" ? -300001 : 1)).toISOString() }];
    const started = await begin(f, flow);
    assert.equal(started.response.status, 403);
    assert.doesNotMatch(started.html, /Authenticator setup key|data:image\/gif/);
    assert.equal(f.store.one("SELECT enrollment FROM pasofi_authenticator_flows").enrollment, null);
    await flow.continue(started.state);
    assert.equal(flow.denials.length, 1);
    assert.deepEqual(flow.claims, {});
  });
});

test("Farmer authenticator keeps the existing bounded incorrect-code limit", async t => {
  const f = fixture(t), flow = f.flow(), started = await begin(f, flow), key = setupKey(started.html);
  const valid = authenticatorCode(key, Math.floor(f.now() / 30000));
  const wrong = valid === "000000" ? "111111" : "000000";
  for (let i = 0; i < 5; i++) {
    const response = await f.call(factorPath, "POST", new URLSearchParams({ csrf: started.csrf, code: wrong }).toString(), started.headers);
    assert.equal(response.status, 400);
  }
  assert.equal((await verify(f, started, key)).status, 429);
  await flow.continue(started.state);
  assert.deepEqual(flow.claims, {});
  assert.equal(flow.denials.length, 1);
});

test("ordinary Farmer signup and another product's PAPE request retain ordinary enrollment", async t => {
  for (const product of ["farmer", "factory"]) await t.test(product, async sub => {
    const f = fixture(sub, { existing: false, product }), flow = f.flow();
    if (product === "farmer") flow.event.transaction.acr_values = [];
    await flow.execute();
    assert.deepEqual(flow.denials, []);
    assert.deepEqual(flow.redirects, []);
    const actor = f.store.lookup(f.env.issuer, f.subject);
    assert.equal(actor.status, "active");
    assert.deepEqual(flow.claims[ns + "products"], [product]);
    assert.deepEqual(flow.claims[ns + "roles"], ["user"]);
    assert.equal(flow.claims[ns + "mfa_time"], undefined);
    assert.equal(f.store.activeGrant(actor.id, product).role, "user");
  });
});

test("Farmer refresh neither starts a factor nor fabricates a new MFA timestamp", async t => {
  const f = fixture(t), flow = f.flow();
  flow.event.transaction.protocol = "oauth2-refresh-token";
  await flow.execute();
  assert.deepEqual(flow.denials, []);
  assert.deepEqual(flow.redirects, []);
  assert.equal(flow.claims[ns + "mfa_time"], undefined);
  assert.deepEqual(flow.claims[ns + "roles"], ["user"]);
});

test("schema upgrade preserves an existing default-purpose continuation without making it a Farmer proof", t => {
  const directory = mkdtempSync(join(tmpdir(), "onesa-farmer-upgrade-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, "identity.sqlite"), now = Date.now();
  const legacy = new DatabaseSync(path);
  // This is the deployed flow table, before the three optional context fields.
  legacy.exec(`CREATE TABLE accounts(id TEXT PRIMARY KEY, email TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','active','suspended','rejected')),
    revision INTEGER NOT NULL DEFAULT 1);
  INSERT INTO accounts(id,email,status) VALUES('stable-account','legacy@example.test','active');
  CREATE TABLE pasofi_authenticator_flows(
    ticket_hash TEXT PRIMARY KEY, id TEXT NOT NULL REFERENCES accounts ON DELETE CASCADE,
    client TEXT NOT NULL, audience TEXT NOT NULL, expires INTEGER NOT NULL,
    browser_hash TEXT UNIQUE, state TEXT, csrf TEXT, attempts INTEGER NOT NULL DEFAULT 0,
    verified_at INTEGER, receipt_hash TEXT UNIQUE,
    continuation TEXT NOT NULL DEFAULT 'receipt' CHECK(continuation IN ('receipt','state')), enrollment TEXT
  )`);
  legacy.prepare(`INSERT INTO pasofi_authenticator_flows(ticket_hash,id,client,audience,expires,state,verified_at,continuation)
    VALUES(?,?,?,?,?,?,?,'state')`).run("legacy-ticket", "stable-account", "legacy-client", audience,
    now + 60000, "provider-state-from-before-upgrade", now - 1000);
  legacy.close();
  const store = openStore(path);
  t.after(() => store.db.close());
  const migrated = store.one("SELECT * FROM pasofi_authenticator_flows");
  assert.equal(migrated.purpose, null);
  assert.equal(migrated.nonce, null);
  assert.equal(migrated.product, null);
  assert.equal(migrated.verified_at, now - 1000);
  const authenticator = accountAuthenticator(store, Buffer.alloc(32, 7));
  assert.equal(authenticator.finishPasoFi("stable-account", "legacy-client", audience,
    migrated.state, undefined, now, { purpose, nonce: "N".repeat(43) }), undefined);
  assert.equal(store.one("SELECT count(*) AS n FROM pasofi_authenticator_flows").n, 1);
  assert.equal(authenticator.finishPasoFi("stable-account", "legacy-client", audience,
    migrated.state, undefined, now).verified_at, now - 1000);
  assert.equal(authenticator.finishPasoFi("stable-account", "legacy-client", audience,
    migrated.state, undefined, now), undefined);
});
