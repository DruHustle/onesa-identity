import test from "node:test";
import assert from "node:assert/strict";
import { authenticatorCode } from "../src/authenticator.js";
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { openStore, digest, products, registrations, accountProducts, productAdministratorRequests } from "../src/store.js";
import { createApp } from "../src/web.js";
import { configuration } from "../src/server.js";
import { registrationReturns, returnKey } from "../src/registration-returns.js";
import {
  applySnapshot,
  replayDelta,
  rollbackDelta,
} from "../migration/reconcile.js";
import action from "../auth0/post-login.cjs";
import signupAction from "../auth0/pre-registration.cjs";
import { applyProofs } from "../migration/link-proof.js";
import { bootstrapIdentityAdmin } from "../migration/identity-admin.js";
import { bootstrapPlatformAdministrators } from "../migration/platform-admin.js";
test("audit chain upgrades legacy rows, blocks mutation and detects tampering", () => {
  const directory = mkdtempSync(join(tmpdir(), "onesa-audit-"));
  const file = join(directory, "identity.sqlite");
  const legacy = new DatabaseSync(file);
  legacy.exec(`
    CREATE TABLE audit(
      seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL,
      action TEXT NOT NULL, target TEXT, detail TEXT NOT NULL
    );
    INSERT INTO audit VALUES(7,1700000000000,'legacy','migration',NULL,'{"legacy":true}');
  `);
  legacy.close();

  const store = openStore(file);
  try {
    const upgraded = store.verifyAuditChain();
    assert.equal(upgraded.entries, 1);
    assert.match(upgraded.head, /^[0-9a-f]{64}$/);

    const user = store.register(
      "https://auth.onesa.test/",
      "audit-chain-user",
      "audit-chain@onesa.test",
    );
    store.invite(user.id, "audit-invite@onesa.test");
    assert.equal(store.verifyAuditChain().entries, 3);

    assert.throws(
      () => store.run("UPDATE audit SET detail=? WHERE seq=7", "{}"),
      /append-only/,
    );
    assert.throws(
      () => store.run("DELETE FROM audit WHERE seq=7"),
      /append-only/,
    );

    // Simulate an out-of-band database operator bypassing the application
    // guard. The next integrity check must detect the altered historical row.
    store.db.exec("DROP TRIGGER audit_append_only_update");
    store.run("UPDATE audit SET detail=? WHERE seq=7", '{"tampered":true}');
    assert.throws(
      () => store.verifyAuditChain(),
      /Identity audit integrity failure at sequence 7/,
    );
  } finally {
    store.db.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

test("stored admin grants migrate to administrator and the rename is audited", () => {
  const directory = mkdtempSync(join(tmpdir(), "onesa-role-rename-"));
  const file = join(directory, "identity.sqlite");
  const first = openStore(file);
  const account = first.register(env.issuer, "oidc|legacy-admin", "legacy-admin@onesa.test");
  first.run("UPDATE accounts SET status='active' WHERE id=?", account.id);
  first.run("INSERT INTO grants VALUES(?,?,?,?)", account.id, "identity", "admin", "active");
  first.db.close();
  const migrated = openStore(file);
  try {
    assert.equal(migrated.activeGrant(account.id, "identity").role, "administrator");
    const event = migrated.one("SELECT actor,action,detail FROM audit WHERE target=? ORDER BY seq DESC LIMIT 1", account.id);
    assert.equal(event.actor, "system:administrator-role-migration");
    assert.equal(event.action, "administrator-role-renamed");
    assert.deepEqual(JSON.parse(event.detail), {
      product: "identity", from: "admin", to: "administrator", status: "active",
    });
  } finally {
    migrated.db.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

const env = {
  origin: "https://identity-admin.onesa.test",
  issuer: "https://auth.onesa.test/",
  clientId: "account-ui",
  policyKey: "controlled-test-key",
  resources: new Map([
    [
      "https://api.docs.onesa.eu",
      { product: "internal-documents", clients: ["docs-web"] },
    ],
    [
      "https://api.farmer.onesa.eu",
      { product: "farmer", clients: ["farmer-web"] },
    ],
  ]),
};

test("resource registry rejects missing, non-HTTPS and ambiguous audiences", () => {
  const base = {
    OIDC_ISSUER: env.issuer,
    IDENTITY_ORIGIN: env.origin,
    OIDC_CLIENT_ID: env.clientId,
    OIDC_CLIENT_SECRET: "controlled-client-secret",
    ACTION_POLICY_KEY: "x".repeat(32),
  };
  const valid = {
    "https://api.docs.onesa.eu": {
      product: "internal-documents",
      clients: ["docs-web"],
    },
  };
  assert.equal(
    configuration({
      ...base,
      RESOURCE_CLIENTS_JSON: JSON.stringify(valid),
    }).resources.get("https://api.docs.onesa.eu").product,
    "internal-documents",
  );
  for (const audience of [
    "",
    "not-a-url",
    "http://api.docs.onesa.eu",
    "https://user:pass@api.docs.onesa.eu",
    "https://api.docs.onesa.eu?forward=1",
    "https://api.docs.onesa.eu#fragment",
  ]) {
    assert.throws(
      () =>
        configuration({
          ...base,
          RESOURCE_CLIENTS_JSON: JSON.stringify({
            [audience]: { product: "farmer", clients: ["farmer-web"] },
          }),
        }),
      /Invalid resource registry/,
      audience,
    );
  }
  assert.throws(
    () =>
      configuration({
        ...base,
        RESOURCE_CLIENTS_JSON: JSON.stringify({
          "https://api.docs.onesa.eu": {
            product: "farmer",
            clients: ["farmer-web", "farmer-web"],
          },
        }),
      }),
    /Invalid resource registry/,
  );
  // A product opts in to eight-hour admin sessions with a plain boolean.
  const opted = configuration({ ...base, RESOURCE_CLIENTS_JSON: JSON.stringify({
    "https://api.factory.onesa.eu": { product: "factory", clients: ["factory-web"], factorSession: true } }) });
  assert.equal(opted.resources.get("https://api.factory.onesa.eu").factorSession, true);
  for (const factorSession of ["true", 1, null])
    assert.throws(() => configuration({ ...base, RESOURCE_CLIENTS_JSON: JSON.stringify({
      "https://api.factory.onesa.eu": { product: "factory", clients: ["factory-web"], factorSession } }) }),
    /Invalid resource registry/, String(factorSession));
});

test("internal staff tools can share one audience, selected by the exact registered callback", async t => {
  const base = {
    OIDC_ISSUER: env.issuer, IDENTITY_ORIGIN: env.origin, OIDC_CLIENT_ID: env.clientId,
    OIDC_CLIENT_SECRET: "controlled-client-secret", ACTION_POLICY_KEY: "x".repeat(32),
  };
  const audience = "https://api.portal.onesa.test";
  const docsCallback = "https://docs.internal.onesa.test/callback";
  const portalCallback = "https://portal.onesa.test/api/v1/auth/managed/callback";
  const shared = (members, product = "portal", extra = {}) => configuration({ ...base,
    RESOURCE_CLIENTS_JSON: JSON.stringify({ [audience]: { product, clients: ["intranet"], members, ...extra } }) });
  const docs = { product: "internal-documents", clients: ["intranet"], callbacks: [docsCallback] };
  const resources = shared([docs]).resources;
  assert.deepEqual(resources.get(audience).members, [docs]);
  for (const [members, product, extra] of [
    [[{ ...docs, product: "ai" }]],
    [[docs], "farmer"],
    [[{ ...docs, product: "portal" }]],
    [[docs, { ...docs, product: "security" }]],
    [[{ ...docs, callbacks: [docsCallback + "?next=/"] }]],
    [[{ ...docs, callbacks: ["http://docs.internal.onesa.test/callback"] }]],
    [[{ ...docs, callbacks: [env.origin + "/callback"] }]],
    [[{ ...docs, callbacks: [] }]],
    [[{ ...docs, clients: [] }]],
    [[{ ...docs, enrollmentCallbacks: [] }]],
    [[]],
    [{}],
    [[docs], "portal", { enrollmentCallbacks: [{ client: "intranet", redirectUri: portalCallback }] }],
  ]) assert.throws(() => shared(members, product, extra), /Invalid (shared audience|resource|application enrollment) registry/,
    JSON.stringify(members));

  const { call, store, admin } = await fixture(t, { resources, authenticatorKey: Buffer.alloc(32, 7) });
  const subject = "oidc|docs-editor";
  const actor = store.register(env.issuer, subject, "docs-editor@onesa.test");
  const revision = () => store.lookup(env.issuer, subject).revision;
  store.change(admin.id, actor.id, revision(), { kind: "status", status: "active" });
  store.change(admin.id, actor.id, revision(), { kind: "grant", product: "internal-documents", role: "editor", status: "active" });
  const decide = (values = {}) => call("/internal/decision", "POST",
    JSON.stringify({ subject, audience, client: "intranet", ...values }), { authorization: "Bearer " + env.policyKey });
  const docsDecision = await decide({ redirectUri: docsCallback });
  assert.equal(docsDecision.status, 200);
  assert.deepEqual(await docsDecision.json(),
    { user_id: actor.id, product: "internal-documents", roles: ["editor"], require_mfa: true });
  // The first sign-in's enrollment carries the same callback.
  assert.equal((await (await decide({ enrollment: { verified: true, protocol: "oidc-basic-profile",
    redirectUri: docsCallback, email: "docs-editor@onesa.test" } })).json()).product, "internal-documents");
  // A Docs grant never becomes Portal access on the shared audience.
  for (const values of [{}, { redirectUri: portalCallback }, { redirectUri: docsCallback + "/" },
    { redirectUri: "https://docs.internal.onesa.test/callback?x=1" }])
    assert.equal((await decide(values)).status, 403, JSON.stringify(values));
  assert.equal((await decide({ redirectUri: docsCallback, client: "other-client" })).status, 403);
  store.change(admin.id, actor.id, revision(), { kind: "grant", product: "portal", role: "viewer", status: "active" });
  assert.deepEqual(await (await decide({ redirectUri: portalCallback })).json(),
    { user_id: actor.id, product: "portal", roles: ["viewer"], require_mfa: true });
  assert.equal((await (await decide({})).json()).product, "portal");
  assert.equal((await (await decide({ redirectUri: docsCallback })).json()).product, "internal-documents");

  // The authenticator step names the selected tool and rechecks it at finish.
  const service = (phase, values) => call("/internal/pasofi-authenticator/" + phase, "POST", JSON.stringify({
    subject, clientId: "intranet", audience, continuation: "state", redirectUri: docsCallback, ...values,
  }), { authorization: "Bearer " + env.policyKey });
  const { ticket } = await (await service("start", { allowEnrollment: true })).json();
  const state = "docs-state-from-the-original-auth0-transaction";
  const bound = await call("/account/pasofi-authenticator?ticket=" + ticket + "&state=" + state);
  const cookies = { cookie: bound.headers.getSetCookie()[0].split(";")[0], origin: env.origin };
  assert.match(await (await call("/account/pasofi-authenticator", "GET", undefined, cookies)).text(),
    /<title>Set up your authenticator for Internal Documents · Onesa Account<\/title>/);
  store.change(admin.id, actor.id, revision(), { kind: "grant", product: "internal-documents", role: "editor", status: "revoked" });
  assert.equal((await service("start", {})).status, 403);
  assert.equal((await service("start", { redirectUri: portalCallback })).status, 200);
});

test("Oracle staging requires a separate issuer, Account host, data store and product returns", () => {
  const issuer = "https://auth-staging.onesa.test/";
  const account = "https://account-staging.onesa.test";
  const dashboard = "https://infra-staging.onesa.test/access-requested";
  const registry = (infrastructure, user) => JSON.stringify({portal: {web: {infrastructure, user}}});
  const stage = {
    IDENTITY_ENVIRONMENT: "staging",
    IDENTITY_STORE_MODE: "existing",
    OIDC_ISSUER: issuer,
    IDENTITY_ORIGIN: account,
    OIDC_CLIENT_ID: "stage-account",
    OIDC_CLIENT_SECRET: "synthetic-stage-client-secret",
    ACTION_POLICY_KEY: "b".repeat(32),
    RESOURCE_CLIENTS_JSON: '{"https://portal-api-staging.onesa.test":{"product":"portal","clients":["stage-dashboard"]}}',
    REGISTRATION_RETURNS_JSON: registry(dashboard),
  };
  const result = configuration(stage);
  assert.equal(result.issuer, issuer);
  assert.equal(result.origin, account);
  assert.equal(result.requireExistingStore, true);
  assert.equal(result.registrationReturns.get("portal/web/admin/infrastructure"), dashboard);

  const docs = "https://docs-staging.onesa.test/registration/return";
  const docsRegistry = destination => JSON.stringify({"internal-documents": {web: destination}});
  const docsOnly = configuration({
    ...stage,
    RESOURCE_CLIENTS_JSON: '{"https://docs-api-staging.onesa.test":{"product":"internal-documents","clients":["stage-docs"]}}',
    REGISTRATION_RETURNS_JSON: docsRegistry(docs),
  });
  assert.equal(docsOnly.registrationReturns.get("internal-documents/web/user"), docs);
  assert.equal(docsOnly.registrationReturns.get("internal-documents/web/admin"), docs);
  assert.equal(docsOnly.registrationReturns.has("portal/web/admin/infrastructure"), false);
  assert.throws(() => configuration({
    ...stage, REGISTRATION_RETURNS_JSON: docsRegistry("https://docs.internal.onesa.eu/registration/return"),
  }), /nonproduction HTTPS hosts/);

  const hotspotRegistry = destination => JSON.stringify({
    portal: { web: { infrastructure: dashboard } },
    pasofi: { web: { "pasofi-hotspot": destination } },
  });
  const hotspot = "https://hotspot-staging.onesa.test/?registration=complete";
  assert.equal(configuration({ ...stage, REGISTRATION_RETURNS_JSON: hotspotRegistry(hotspot) })
    .registrationReturns.get("pasofi/web/user/pasofi-hotspot"), hotspot);
  assert.throws(() => configuration({ ...stage, REGISTRATION_RETURNS_JSON: hotspotRegistry(
    "https://hotspot.pasofi.mobile.onesa.eu.:8443/?registration=complete",
  ) }), /nonproduction HTTPS hosts/);

  for (const invalid of [
    {OIDC_ISSUER: "https://auth.onesa.eu/"},
    {OIDC_ISSUER: "https://onesa.eu.auth0.com/"},
    {OIDC_ISSUER: "https://auth.onesa.eu.:8443/"},
    {IDENTITY_ORIGIN: "https://account.onesa.eu"},
    {IDENTITY_ORIGIN: issuer},
  ]) {
    assert.throws(() => configuration({...stage, ...invalid}), /separate nonproduction issuer and Account/);
  }
  assert.throws(() => configuration({...stage, IDENTITY_STORE_MODE: "create"}), /commissioned store/);
  for (const returnValue of [undefined, "{}", '{"internal-documents":{"web":{}}}']) {
    assert.throws(() => configuration({...stage, REGISTRATION_RETURNS_JSON: returnValue}), /explicit product registration returns/);
  }
  for (const returnValue of [registry(account + "/access-requested"), registry(issuer + "access-requested")]) {
    assert.throws(() => configuration({...stage, REGISTRATION_RETURNS_JSON: returnValue}), /separate Infrastructure registration landing/);
  }
  for (const target of ["https://portal.onesa.eu/account/registered", "https://it-infrastructure.onesa.eu.:8443/access-requested"]) {
    const registration = target.includes("it-infrastructure") ? registry(target) : registry(dashboard, target);
    assert.throws(() => configuration({...stage, REGISTRATION_RETURNS_JSON: registration}), /nonproduction HTTPS hosts/);
  }
  assert.throws(() => configuration({...stage, AUTH0_VERIFICATION_ORIGIN: "https://onesa.eu.auth0.com",
    AUTH0_VERIFICATION_CLIENT_ID: "stage-verification"}), /separate email verification tenant/);
  // Staging takes no production callback and no app scheme: an installed app is the production app.
  const stageEnrollment = redirectUri => configuration({ ...stage, RESOURCE_CLIENTS_JSON: JSON.stringify({
    "https://pasofi-api.staging.test": {
      product: "pasofi", clients: ["stage-web"], enrollmentCallbacks: [{ client: "stage-web", redirectUri }],
    },
  }) });
  for (const redirectUri of ["https://pasofi.mobile.onesa.eu/onesa-callback.html", "eu.example.pasofi://signin/callback"])
    assert.throws(() => stageEnrollment(redirectUri), /Invalid application enrollment registry/, redirectUri);
  assert.ok(stageEnrollment("https://pasofi.staging.test/callback"));
});

async function fixture(t, overrides = {}) {
  const store = openStore(":memory:");
  t.after(() => store.db.close());
  let factor = Date.now(),
    subject = "oidc|identity-admin";
  const defaultRedeem = async () => ({
    iss: env.issuer,
    sub: subject,
    email_verified: true,
    email: subject.split("|")[1] + "@onesa.test",
    "https://onesa.eu/claims/mfa_time": Math.floor(factor / 1000),
  });
  let redeem = defaultRedeem;
  const fake = {
    authorize: async (p) => env.issuer + "authorize?" + new URLSearchParams(p),
    redeem: (...args) => redeem(...args),
  };
  const app = createApp(store, { ...env, ...overrides }, fake);
  const call = (url, method = "GET", body, headers = {}) =>
    app(new Request(env.origin + url, { method, headers, body }));
  async function login(name, returnTo = "/admin", factorTime = Date.now()) {
    subject = "oidc|" + name;
    factor = factorTime;
    const start = await call("/login?return=" + encodeURIComponent(returnTo)),
      params = new URL(start.headers.get("location")).searchParams,
      flow = start.headers.getSetCookie()[0].split(";")[0];
    assert.equal(params.get("code_challenge_method"), "S256");
    assert.ok(params.get("nonce"));
    assert.equal(params.get("redirect_uri"), env.origin + "/callback");
    const response = await call(
      "/callback?code=controlled&state=" + params.get("state"),
      "GET",
      undefined,
      { cookie: flow },
    );
    assert.equal(response.status, 303);
    return {
      cookie: response.headers.getSetCookie()[0].split(";")[0],
      url: response.headers.get("location"),
    };
  }
  const admin = store.register(
    env.issuer,
    "oidc|identity-admin",
    "identity-admin@onesa.test",
  );
  store.change("bootstrap", admin.id, 1, { kind: "status", status: "active" });
  store.change("bootstrap", admin.id, 2, {
    kind: "grant",
    product: "identity",
    role: "administrator",
    status: "active",
  });
  return { store, call, login, admin, setRedeem: (next) => { redeem = next ?? defaultRedeem; } };
}

test("infrastructure SSO rechecks an active assigned Portal administrator grant for the linked database account", async t => {
  const audience = "https://portal-api.example.test";
  const client = "direct-intranet";
  const resource = { product: "portal", clients: [client], platformAdmin: true };
  const { store, call } = await fixture(t, {resources: new Map([[audience, resource]])});
  const subject = "auth0|linked-admin";
  const admin = store.register(env.issuer, subject, "admin@example.test", "", undefined, null, undefined, true);
  const review = (sub = subject, extra = {}) => call("/internal/decision", "POST",
    JSON.stringify({subject: sub, audience, client, authenticationIntent: "infrastructure-admin", ...extra}),
    {authorization: "Bearer " + env.policyKey, "content-type": "application/json"});
  const grant = (product, role, status = "active") => store.run(
    "INSERT OR REPLACE INTO grants(id,product,role,status) VALUES(?,?,?,?)", admin.id, product, role, status);
  const assertRole = async role => {
    const response = await review();
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), {user_id: admin.id, product: "portal", roles: [role], infrastructure_grant: "assigned"});
  };
  store.run("UPDATE accounts SET status='active' WHERE id=?", admin.id);
  // A verified account and shared registration approvals alone do not assign this admin role.
  store.audit(admin.id, "shared-registration", admin.id, {tier: "admin", status: "active"});
  assert.equal((await review()).status, 403);
  grant("portal", "viewer");
  assert.equal((await review()).status, 403);
  grant("portal", "owner");
  await assertRole("owner");
  assert.equal((await review("auth0|different-account")).status, 403);
  assert.equal((await review(subject, {client: "other-client"})).status, 403);
  grant("portal", "owner", "revoked");
  assert.equal((await review()).status, 403);
  store.run("INSERT INTO product_administrators(id,product,status) VALUES(?,'portal','active')", admin.id);
  await assertRole("administrator");
  store.run("UPDATE product_administrators SET status='revoked' WHERE id=?", admin.id);
  grant("platform", "administrator");
  await assertRole("administrator");
  resource.platformAdmin = false;
  assert.equal((await review()).status, 403);
  grant("portal", "administrator");
  await assertRole("administrator");
  store.run("UPDATE accounts SET status='suspended' WHERE id=?", admin.id);
  assert.equal((await review()).status, 403);
});

test("shared clients enroll from an exact verified product callback and check grants on every refresh", async (t) => {
  const pasoFi = "https://pasofi-api.example.test";
  const farmer = "https://farmer-api.example.test";
  const documents = "https://internal-api.example.test";
  const web = "shared-web";
  const native = "shared-native";
  const pasoFiWeb = "https://pasofi.example.test/callback";
  const pasoFiNative = "https://app.pasofi.example.test/ios/callback";
  const farmerWeb = "https://farmer.example.test/callback";
  const docsWeb = "https://docs.example.test/callback";
  const catalog = {
    [pasoFi]: { product: "pasofi", clients: [web, native], enrollmentCallbacks: [
      { client: web, redirectUri: pasoFiWeb }, { client: native, redirectUri: pasoFiNative },
    ] },
    [farmer]: { product: "farmer", clients: [web], enrollmentCallbacks: [{ client: web, redirectUri: farmerWeb }] },
    [documents]: { product: "internal-documents", clients: [web] },
  };
  const config = resourceCatalog => configuration({
    OIDC_ISSUER: env.issuer, IDENTITY_ORIGIN: env.origin, OIDC_CLIENT_ID: env.clientId,
    OIDC_CLIENT_SECRET: "test-client-secret", ACTION_POLICY_KEY: env.policyKey.padEnd(32, "x"),
    RESOURCE_CLIENTS_JSON: JSON.stringify(resourceCatalog),
  });
  for (const [audience, change] of [
    [pasoFi, [{ client: web, redirectUri: farmerWeb }]],
    [pasoFi, [{ client: web, redirectUri: pasoFiWeb + "?extra=1" }]],
    [pasoFi, [{ client: "unbound-client", redirectUri: pasoFiWeb }]],
    [pasoFi, [{ client: env.clientId, redirectUri: env.origin + "/callback" }]],
    [documents, [{ client: web, redirectUri: docsWeb }]],
  ]) {
    assert.throws(() => config({ ...catalog, [audience]: {
      ...catalog[audience], enrollmentCallbacks: change,
    } }), /Invalid application enrollment registry/);
  }
  const { resources, policyKey } = config(catalog);
  const { store, call, admin } = await fixture(t, { resources, policyKey });
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(new URL(url).origin, env.origin);
    assert.equal(options.redirect, "error");
    return call(new URL(url).pathname, options.method, options.body, options.headers);
  });
  const log = t.mock.method(console, "log", () => {});
  const secrets = {
    POLICY_ORIGIN: env.origin, POLICY_URL: env.origin + "/internal/decision", POLICY_KEY: policyKey,
    ACCOUNT_CLIENT_ID: env.clientId,
  };
  const transaction = { protocol: "oidc-basic-profile", redirect_uri: pasoFiWeb, response_type: ["code"] };
  for (const [client, redirectUri, allowed] of [
    [undefined, pasoFiWeb, true],
    [web, pasoFiWeb, true],
    [native, pasoFiNative, true],
    [native, pasoFiWeb, false],
    [web, docsWeb, false],
    [web, pasoFiWeb + "?extra=1", false],
  ]) {
    const denied = [];
    await signupAction.onExecutePreUserRegistration({
      secrets,
      client: client ? { client_id: client } : undefined,
      transaction: { ...transaction, redirect_uri: redirectUri },
    }, { access: { deny: reason => denied.push(reason) } });
    assert.equal(!denied.length, allowed);
  }
  assert.equal(log.mock.callCount(), 3);

  const subject = "auth0|pasofi-shared-fixture";
  const email = "new-from-product@example.test";
  async function issue(overrides = {}) {
    const claims = {};
    const denied = [];
    const event = {
      secrets, transaction, user: { user_id: subject, email, email_verified: true },
      resource_server: { identifier: pasoFi }, client: { client_id: web },
      ...overrides,
    };
    await action.onExecutePostLogin(event, {
      access: { deny: reason => denied.push(reason) },
      accessToken: { setCustomClaim: (key, value) => { claims[key.replace("https://onesa.eu/claims/", "")] = value; } },
    });
    return { claims, denied };
  }
  const refresh = { protocol: "oauth2-refresh-token", redirect_uri: pasoFiWeb };
  for (const event of [
    { user: { user_id: subject, email, email_verified: false } },
    { transaction: refresh },
    { resource_server: { identifier: farmer } },
    { resource_server: { identifier: documents }, transaction: { ...transaction, redirect_uri: docsWeb } },
    { client: { client_id: native } },
  ]) {
    assert.equal((await issue(event)).denied.length, 1);
    assert.equal(store.lookup(env.issuer, subject), undefined);
  }
  const first = await issue();
  assert.deepEqual(first.denied, []);
  assert.deepEqual(first.claims, { user_id: first.claims.user_id, products: ["pasofi"], roles: ["customer"] });
  const account = store.lookup(env.issuer, subject);
  assert.equal(account.id, first.claims.user_id);
  assert.deepEqual((await issue({ transaction: refresh })).claims, first.claims);
  assert.equal((await issue({ transaction: refresh, resource_server: { identifier: farmer } })).denied.length, 1);
  assert.equal((await issue({ user: { user_id: "auth0|duplicate", email, email_verified: true } })).denied.length, 1);
  const rows = store.all("SELECT detail FROM audit WHERE action='verified-product-enrollment' AND target=?", account.id);
  assert.deepEqual(rows.map(row => JSON.parse(row.detail)), [
    { product: "pasofi", role: "customer", status: "active", client: web, subject },
  ]);
  const farmerEntry = await issue({ resource_server: { identifier: farmer },
    transaction: { ...transaction, redirect_uri: farmerWeb } });
  assert.deepEqual(farmerEntry.claims, { user_id: account.id, products: ["farmer"], roles: ["user"] });
  store.change("reviewer", account.id, store.lookup(env.issuer, subject).revision,
    { kind: "grant", product: "pasofi", role: "customer", status: "revoked" });
  assert.equal((await issue({ transaction: refresh })).denied.length, 1);
  assert.equal((await issue()).denied.length, 1);
  assert.equal(store.activeGrant(account.id, "pasofi"), undefined);
  assert.deepEqual((await issue({ transaction: refresh, resource_server: { identifier: farmer } })).claims,
    farmerEntry.claims);
  const formerSubject = "auth0|legacy-ordinary-fixture";
  const formerEmail = "legacy-ordinary@example.test";
  const former = store.register(env.issuer, formerSubject, formerEmail, "", "user");
  store.change(admin.id, former.id, former.revision, { kind: "status", status: "active" });
  store.change(admin.id, former.id, store.lookup(env.issuer, formerSubject).revision,
    { kind: "registration", tier: "user", status: "active" });
  store.change(admin.id, former.id, store.lookup(env.issuer, formerSubject).revision,
    { kind: "registration", tier: "user", status: "revoked" });
  assert.equal((await issue({ user: { user_id: formerSubject, email: formerEmail, email_verified: true } })).denied.length, 1);
  assert.equal(store.activeGrant(former.id, "pasofi"), undefined);
});
test("a first sign-in from an app enrolls through its own scheme or a callback it shares with the website", async (t) => {
  const web = "product-web", native = "shared-native", staff = "staff-web";
  const factory = "https://factory-api.example.test", farmer = "https://farmer-api.example.test";
  const documents = "https://documents-api.example.test";
  const factoryWeb = "https://factory.example.test/callback", factoryApp = "eu.example.factory://signin/callback";
  const farmerWeb = "https://farmer.example.test/callback";
  const catalog = {
    [factory]: { product: "factory", clients: [web, native], enrollmentCallbacks: [
      { client: web, redirectUri: factoryWeb }, { client: native, redirectUri: factoryApp }] },
    [farmer]: { product: "farmer", clients: [web, native], enrollmentCallbacks: [
      { client: web, redirectUri: farmerWeb }, { client: native, redirectUri: farmerWeb }] },
    [documents]: { product: "internal-documents", clients: [staff] },
  };
  const config = resourceCatalog => configuration({
    OIDC_ISSUER: env.issuer, IDENTITY_ORIGIN: env.origin, OIDC_CLIENT_ID: env.clientId,
    OIDC_CLIENT_SECRET: "test-client-secret", ACTION_POLICY_KEY: env.policyKey.padEnd(32, "x"),
    RESOURCE_CLIENTS_JSON: JSON.stringify(resourceCatalog),
  });
  for (const redirectUri of [
    "http://factory.example.test/callback",
    "factory://signin/callback",
    "javascript:alert(1)",
    "eu.example.factory:signin",
    "eu.example.factory:///callback",
    "eu.example.factory://signin/callback?next=1",
    "eu.example.factory://signin/callback#next",
    "eu.example.factory://name@signin/callback",
    "EU.example.factory://signin/callback",
    farmerWeb,
  ]) assert.throws(() => config({ ...catalog, [factory]: { ...catalog[factory],
    enrollmentCallbacks: [{ client: native, redirectUri }] } }), /Invalid application enrollment registry/, redirectUri);
  // The same client and callback twice is a mistake, not a second client.
  assert.throws(() => config({ ...catalog, [farmer]: { ...catalog[farmer],
    enrollmentCallbacks: [{ client: web, redirectUri: farmerWeb }, { client: web, redirectUri: farmerWeb }] } }),
    /Invalid application enrollment registry/);

  const { resources, policyKey } = config(catalog);
  const { store, call } = await fixture(t, { resources, policyKey });
  const sent = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    sent.push(JSON.parse(options.body));
    return call(new URL(url).pathname, options.method, options.body, options.headers);
  });
  t.mock.method(console, "log", () => {});
  const secrets = {
    POLICY_ORIGIN: env.origin, POLICY_URL: env.origin + "/internal/decision", POLICY_KEY: policyKey,
    ACCOUNT_CLIENT_ID: env.clientId,
  };
  async function signUp(client, transaction) {
    const denied = [];
    await signupAction.onExecutePreUserRegistration({ secrets, client: client && { client_id: client },
      transaction: { protocol: "oidc-basic-profile", ...transaction } }, { access: { deny: reason => denied.push(reason) } });
    return !denied.length;
  }
  // Hosted sign-up can leave out the callback: the registered application decides.
  for (const [client, transaction, allowed] of [
    [web, {}, true],
    [native, { redirect_uri: null }, true],
    [native, { redirect_uri: "" }, true],
    [native, { redirect_uri: factoryApp }, true],
    [native, { redirect_uri: farmerWeb }, true],
    [native, { redirect_uri: factoryWeb }, false],
    [native, { redirect_uri: "eu.example.other://signin/callback" }, false],
    [native, { redirect_uri: 7 }, false],
    [web, { protocol: "oauth2-refresh-token" }, false],
    [web, { response_type: ["token"] }, false],
    [staff, {}, false],
    ["unknown-client", {}, false],
    [undefined, {}, false],
  ]) assert.equal(await signUp(client, transaction), allowed, JSON.stringify([client, transaction]));
  assert.deepEqual(sent[0], { client: web });

  async function issue(name, audience, client, redirectUri, verified = true) {
    const claims = {}, denied = [];
    await action.onExecutePostLogin({
      secrets, transaction: { protocol: "oidc-basic-profile", redirect_uri: redirectUri, response_type: ["code"] },
      user: { user_id: "auth0|" + name, email: name + "@example.test", email_verified: verified },
      resource_server: { identifier: audience }, client: { client_id: client },
    }, {
      access: { deny: reason => denied.push(reason) },
      accessToken: { setCustomClaim: (key, value) => { claims[key.replace("https://onesa.eu/claims/", "")] = value; } },
    });
    return { claims, denied };
  }
  for (const [name, audience, product, redirectUri] of [
    ["app-factory", factory, "factory", factoryApp], ["app-farmer", farmer, "farmer", farmerWeb]]) {
    assert.equal((await issue(name, audience, native, redirectUri, false)).denied.length, 1);
    assert.equal((await issue(name, audience, native, redirectUri + "/x")).denied.length, 1);
    assert.equal(store.lookup(env.issuer, "auth0|" + name), undefined);
    const first = await issue(name, audience, native, redirectUri);
    assert.deepEqual(first.denied, []);
    assert.deepEqual(first.claims, { user_id: first.claims.user_id, products: [product], roles: ["user"] });
  }
  // One product's app callback opens no other product.
  assert.equal((await issue("app-other", farmer, native, factoryApp)).denied.length, 1);
  assert.equal(store.lookup(env.issuer, "auth0|app-other"), undefined);
});
test("PasoFi and Mobile share one audience: the callback or a named refresh selects Mobile, never a PasoFi grant", async (t) => {
  const audience = "https://pasofi-api.example.test";
  const web = "shared-web", native = "shared-native";
  const pasoFiWeb = "https://pasofi.example.test/callback";
  const pasoFiNative = "https://app.pasofi.example.test/ios/callback";
  const mobileWeb = "https://mobile.example.test/api/v1/auth/onesa/callback";
  const mobile = { product: "mobile", clients: [web], callbacks: [mobileWeb],
    enrollmentCallbacks: [{ client: web, redirectUri: mobileWeb }] };
  const entry = { product: "pasofi", clients: [web, native], enrollmentCallbacks: [
    { client: web, redirectUri: pasoFiWeb }, { client: native, redirectUri: pasoFiNative }], members: [mobile] };
  const config = value => configuration({
    OIDC_ISSUER: env.issuer, IDENTITY_ORIGIN: env.origin, OIDC_CLIENT_ID: env.clientId,
    OIDC_CLIENT_SECRET: "test-client-secret", ACTION_POLICY_KEY: env.policyKey.padEnd(32, "x"),
    RESOURCE_CLIENTS_JSON: JSON.stringify({ [audience]: value }),
  });
  for (const change of [
    { members: [{ ...mobile, product: "ai" }] },
    { members: [{ ...mobile, product: "portal" }] },
    { members: [{ ...mobile, enrollmentCallbacks: [{ client: web, redirectUri: pasoFiWeb }] }] },
    { members: [{ ...mobile, callbacks: [pasoFiWeb], enrollmentCallbacks: undefined }] },
    { members: [{ ...mobile, enrollmentCallbacks: [{ client: "other-web", redirectUri: mobileWeb }] }] },
    { members: [{ ...mobile, callbacks: [mobileWeb + "?next=1"] }] },
  ]) assert.throws(() => config({ ...entry, ...change }), /Invalid (shared audience|application enrollment) registry/,
    JSON.stringify(change));
  assert.throws(() => config({ product: "ai", clients: [web], members: [{ product: "mobile", clients: [web], callbacks: [mobileWeb] }] }),
    /Invalid shared audience registry/);
  // A member opts in on its own; the entry's product does not inherit it.
  assert.throws(() => config({ ...entry, members: [{ ...mobile, factorSession: "yes" }] }), /Invalid shared audience registry/);
  const optedMember = config({ ...entry, members: [{ ...mobile, factorSession: true }] }).resources.get(audience);
  assert.equal(optedMember.members[0].factorSession, true);
  assert.equal(optedMember.factorSession, undefined);
  assert.equal(config(entry).resources.get(audience).members[0].factorSession, undefined);
  const { resources, policyKey } = config(entry);
  const { store } = await fixture(t, { resources, policyKey });
  const app = createApp(store, { ...env, resources, policyKey }, {});
  t.mock.method(globalThis, "fetch", async (url, options) =>
    app(new Request(env.origin + new URL(url).pathname, { method: options.method, headers: options.headers, body: options.body })));
  const secrets = {
    POLICY_ORIGIN: env.origin, POLICY_URL: env.origin + "/internal/decision", POLICY_KEY: policyKey,
    ACCOUNT_CLIENT_ID: env.clientId,
  };
  const subject = "auth0|mobile-shared-fixture";
  const email = "mobile-first@example.test";
  async function issue(transaction, body) {
    const claims = {}, denied = [];
    await action.onExecutePostLogin({
      secrets, transaction, request: body ? { body } : {}, user: { user_id: subject, email, email_verified: true },
      resource_server: { identifier: audience }, client: { client_id: web },
    }, {
      access: { deny: reason => denied.push(reason) },
      accessToken: { setCustomClaim: (key, value) => { claims[key.replace("https://onesa.eu/claims/", "")] = value; } },
    });
    return { claims, denied };
  }
  const signIn = redirectUri => ({ protocol: "oidc-basic-profile", redirect_uri: redirectUri, response_type: ["code"] });
  const refresh = { protocol: "oauth2-refresh-token" };
  // A member's registered callback also starts a sign-up, like the entry's own.
  for (const [redirectUri, allowed] of [[mobileWeb, true], [pasoFiWeb, true], [mobileWeb + "/x", false]]) {
    const denied = [];
    await signupAction.onExecutePreUserRegistration({ secrets, client: { client_id: web }, transaction: signIn(redirectUri) },
      { access: { deny: reason => denied.push(reason) } });
    assert.equal(!denied.length, allowed, redirectUri);
  }
  // A first Mobile sign-in enrolls the person as a Mobile customer only.
  const first = await issue(signIn(mobileWeb));
  assert.deepEqual(first.denied, []);
  assert.deepEqual(first.claims, { user_id: first.claims.user_id, products: ["mobile"], roles: ["customer"] });
  const account = store.lookup(env.issuer, subject);
  assert.equal(store.activeGrant(account.id, "pasofi"), undefined);
  // A refresh names Mobile; without the name it is a PasoFi request, which this person has no grant for.
  assert.deepEqual((await issue(refresh, { onesa_product: "mobile" })).claims, first.claims);
  assert.equal((await issue(refresh)).denied.length, 1);
  assert.equal((await issue(refresh, { onesa_product: "farmer" })).denied.length, 1);
  assert.equal((await issue(refresh, { onesa_product: ["mobile"] })).denied.length, 1);
  // The name is read only on a refresh; a sign-in is selected by its callback.
  assert.equal((await issue({ ...signIn(pasoFiWeb), protocol: "oidc-basic-profile" }, { onesa_product: "mobile" }))
    .claims.products[0], "pasofi");
  const pasoFiAccount = store.lookup(env.issuer, subject);
  assert.equal(store.activeGrant(pasoFiAccount.id, "pasofi")?.role, "customer");
  assert.deepEqual((await issue(refresh)).claims.products, ["pasofi"]);
  // Revoking Mobile ends Mobile renewals and leaves PasoFi alone.
  store.change("reviewer", account.id, store.lookup(env.issuer, subject).revision,
    { kind: "grant", product: "mobile", role: "customer", status: "revoked" });
  assert.equal((await issue(refresh, { onesa_product: "mobile" })).denied.length, 1);
  assert.equal((await issue(signIn(mobileWeb))).denied.length, 1);
  assert.deepEqual((await issue(refresh)).claims.products, ["pasofi"]);
});
test("platform administrators are appointed independently with a fresh factor and can lose all-product authority", async (t) => {
  const audience = "https://farmer-api.example.test";
  const resources = new Map([[audience, {product:"farmer", clients:["shared-web"], platformAdmin:true}]]);
  const { store, call, login, admin } = await fixture(t, {resources});
  function active(name, administrator = false) {
    const user = store.register(env.issuer, "oidc|" + name, name + "@example.test");
    store.change(admin.id, user.id, user.revision, {kind:"status", status:"active"});
    if (administrator) store.change(admin.id, user.id, user.revision + 1,
      {kind:"grant", product:"identity", role:"administrator", status:"active"});
    return user.id;
  }
  const second = active("platform-second", true);
  const priorIdentityAdmin = active("identity-only", true);
  const candidate = active("platform-candidate");
  assert.throws(() => bootstrapPlatformAdministrators(store, env.issuer, [admin.id,candidate], "fixture"),
    /Both initial administrators/);
  assert.equal(store.activeGrant(admin.id, "platform"), undefined);
  bootstrapPlatformAdministrators(store, env.issuer, [admin.id,second], "fixture");
  assert.throws(() => bootstrapPlatformAdministrators(store, env.issuer, [admin.id,second], "fixture"),
    /already exists/);

  async function change(session, id, status) {
    const html = await (await call("/admin", "GET", undefined, {cookie:session.cookie})).text();
    const csrf = html.match(/name="csrf" value="([^"]+)"/)?.[1] ?? "unavailable";
    return call("/admin/change","POST",new URLSearchParams({
      csrf,id,status,kind:"platform-administrator",
      revision:store.one("SELECT revision FROM accounts WHERE id=?",id).revision,
    }),{cookie:session.cookie,origin:env.origin});
  }
  const legacy = await login("identity-only");
  assert.equal((await change(legacy,candidate,"active")).status,409);
  const expired = await login("platform-second","/admin",Date.now()-600000);
  assert.notEqual((await change(expired,candidate,"active")).status,303);
  const platform = await login("platform-second");
  assert.equal((await change(platform,second,"revoked")).status,409);
  assert.equal((await change(platform,candidate,"active")).status,303);
  const decision = () => call("/internal/decision","POST",JSON.stringify({
    subject:"oidc|platform-candidate", audience,client:"shared-web",
  }),{authorization:"Bearer "+env.policyKey});
  assert.deepEqual(await (await decision()).json(), {
    user_id:candidate,product:"farmer",roles:["administrator"],platform_administrator:true,require_mfa:true,
  });
  assert.equal((await change(platform,candidate,"revoked")).status,303);
  assert.equal((await decision()).status,403);
  assert.equal(store.all("SELECT seq FROM audit WHERE target=? AND action='grant'",candidate).length,2);
});

test("the Onesa Account entry preserves invitations for sign-in and registration", async (t) => {
  const { call, store } = await fixture(t);
  const invitation = store.invite("identity-admin", "invitee@onesa.test");
  const account = await call("/account?invite=" + invitation);
  const html = await account.text();
  assert.match(html, /<h1>One account, all of Onesa<\/h1>/);
  assert.ok(html.includes('href="/login?invite=' + invitation + '"'));
  assert.ok(html.includes('href="/register?invite=' + invitation + '">Create an account'));
  assert.doesNotMatch(html, /type="password"/);
  for (const [path, hint] of [["/login", null], ["/register", "signup"]]) {
    const start = await call(path + "?invite=" + invitation);
    const location = new URL(start.headers.get("location"));
    assert.equal(location.origin + location.pathname, env.issuer + "authorize");
    assert.equal(location.searchParams.get("screen_hint"), hint);
    assert.equal(location.searchParams.has("ext-onesa-product"), false);
    assert.equal(location.searchParams.get("code_challenge_method"), "S256");
    assert.equal(location.searchParams.get("redirect_uri"), env.origin + "/callback");
    assert.match(start.headers.getSetCookie()[0], path === "/register" ? /Max-Age=900$/ : /Max-Age=300$/);
  }
});

test("the signed-out Account page is focused and existing feature returns still work", async (t) => {
  const { call, login } = await fixture(t);
  for (const path of ["/", "/account"]) {
    const overview = await call(path);
    const html = await overview.text();
    assert.equal(overview.status, 200);
    assert.equal(overview.headers.get("cache-control"), "no-store, no-transform");
    assert.equal(overview.headers.get("strict-transport-security"), "max-age=63072000; includeSubDomains");
    assert.match(html, /<link rel="icon" href="https:\/\/onesa\.eu\/brand\/icons\/v1\/onesa-company-180\.png">/);
    assert.match(html, /One Onesa account signs you in to every Onesa product/);
    assert.equal(overview.headers.has("set-cookie"), false);
    assert.match(html, /<h1>One account, all of Onesa<\/h1>/);
    assert.match(html, /href="\/login">Sign in<\/a>/);
    assert.match(html, /href="\/register">Create an account<\/a>/);
    assert.doesNotMatch(html, /Product access|Account security|Request administrator access|Onesa Farmer/);
    assert.doesNotMatch(html, /<form|identity-admin@onesa\.test/);
    for (const section of ["product-access", "account-security"]) {
      const returnPath = "/account#" + section;
      const member = await login("overview-member", returnPath);
      assert.equal(member.url, returnPath);
      const account = await call("/account", "GET", undefined, { cookie: member.cookie });
      assert.match(await account.text(), new RegExp('<h2 id="' + section + '">'));
    }
  }
  assert.equal((await login("overview-member", "/account#unrecognized")).url, "/account");
  assert.equal((await login("overview-member", "https://example.test/account#account-security")).url, "/account");
});

test("both registration types return to each registered product and platform without transferring Identity credentials", async t => {
  const registry = registrationReturns("https://auth.onesa.eu");
  // Production Account and the Auth0 provider may use different origins.
  assert.deepEqual([...registrationReturns("https://account.onesa.eu")], [...registry]);
  assert.equal(registry.size, 56);
  assert.equal(registry.get("security/web/user"), "https://security.onesa.eu/?registration=complete");
  assert.equal(registry.get("security/web/admin"), "https://security.onesa.eu/?registration=complete");
  assert.equal(registry.get("portal/web/admin"), "https://portal.onesa.eu/account/registered?audience=admin");
  assert.equal(registry.get("portal/web/admin/infrastructure"), "https://it-infrastructure.onesa.eu/access-requested");
  assert.equal(registry.get("portal/web/user"), "https://portal.onesa.eu/account/registered");
  assert.equal(registry.get("internal-documents/web/user"), "https://docs.internal.onesa.eu/registration/return");
  assert.equal(registry.get("farmer/ios/admin"), "smartfarmer://onesa/registered");
  assert.equal(registry.get("pasofi/web/user"), "https://pasofi.mobile.onesa.eu/?registration=complete");
  assert.equal(registry.get("pasofi/web/admin"), "https://pasofi.mobile.onesa.eu/?registration=complete");
  assert.equal(registry.get("pasofi/ios/user"), "com.onesa.pasofi.identity://login/registered");
  assert.equal(registry.get("pasofi/android/user"), "com.onesa.pasofi.identity://login/registered");
  assert.equal(registry.get("pasofi/web/user/pasofi-hotspot"), "https://hotspot.pasofi.mobile.onesa.eu/?registration=complete");
  const resources = new Map(env.resources);
  resources.set("https://api.pasofi.onesa.test", { product: "pasofi", clients: ["pasofi-web"] });
  const { call, setRedeem } = await fixture(t, { registrationReturns: registry, resources });
  setRedeem(async () => ({ iss: env.issuer, sub: "oidc|roundtrip", email: "verified@onesa.test", email_verified: true }));
  for (const [key, exactDestination] of registry) {
    const [product, platform, audience, entry] = key.split("/");
    const query = new URLSearchParams({ product, platform, audience, return_to: "https://different.test/" });
    if (entry) query.set("entry", entry);
    const start = await call("/register?" + query);
    assert.equal(start.status, 303, key);
    const auth = new URL(start.headers.get("location"));
    assert.equal(auth.searchParams.get("redirect_uri"), env.origin + "/callback");
    assert.equal(auth.searchParams.get("code_challenge_method"), "S256");
    assert.equal(auth.searchParams.get("product"), null);
    assert.equal(auth.searchParams.get("entry"), null);
    const cookies = start.headers.getSetCookie().map(c => c.split(";")[0]).join("; ");
    const done = await call("/callback?code=fixture&state=" + auth.searchParams.get("state"), "GET", undefined, { cookie: cookies });
    assert.equal(done.status, 303, key);
    assert.equal(done.headers.get("location"), exactDestination, key);
    assert.ok(done.headers.getSetCookie().some(c => c.startsWith("__Host-onesa-session=")));
    assert.equal((await call("/account/registration/resume", "GET", undefined, { cookie: cookies })).headers.get("location"), "/account");
  }
  assert.equal((await call("/register?product=portal&platform=ios")).status, 503);
  assert.equal((await call("/register?product=unknown")).status, 400);
  assert.equal(registrationReturns("https://staging.onesa.test").size, 0);
  const custom = JSON.stringify({ farmer: { web: "https://pilot.onesa.test/auth/registration/complete" } });
  assert.equal(registrationReturns("https://staging.onesa.test", custom).get(returnKey("farmer", "web", "admin")), "https://pilot.onesa.test/auth/registration/complete");
  for (const [platform, invalid] of [["web", "http://pilot.onesa.test/"], ["ios", "onesamobile://auth/registered"],
      ["ios", "smartfarmer://onesa/callback"], ["ios", "smartfarmer://attacker/registered"],
      ["android", "smartfarmer://onesa.evil.test/registered"],
      ["ios", "smartfarmer://onesa/other-screen"], ["android", "smartfarmer://onesa/registered?next=admin"],
      ["ios", "smartfarmer://onesa/registered#override"], ["ios", "https://attacker.onesa.test/registered"],
      ["web", "https://pilot.onesa.test/entry?code=fixture"]])
    assert.throws(() => registrationReturns(env.origin, JSON.stringify({ farmer: { [platform]: invalid } })));
});

test("only the exact Portal web infrastructure landing can be configured", () => {
  const account = "https://account.onesa.eu";
  const landing = "https://it-infrastructure.onesa.eu/access-requested";
  const approved = JSON.stringify({ portal: { web: { infrastructure: landing } } });
  assert.equal(registrationReturns(account, approved).get("portal/web/admin/infrastructure"), landing);
  for (const [product, platform, destination] of [
    ["portal", "web", "https://other.onesa.test/access-requested"],
    ["portal", "web", landing + "?return=/"],
    ["portal", "web", landing + "#return"],
    ["portal", "web", "https://it-infrastructure.onesa.eu/callback"],
    ["farmer", "web", landing],
    ["portal", "ios", landing],
  ]) {
    const override = JSON.stringify({ [product]: { [platform]: { infrastructure: destination } } });
    assert.throws(() => registrationReturns(account, override));
  }
});

test("the PasoFi hotspot return accepts only the fixed web customer landing for each environment", async t => {
  const account = "https://account.onesa.eu";
  const production = "https://hotspot.pasofi.mobile.onesa.eu/?registration=complete";
  const stage = "https://hotspot-staging.onesa.test/?registration=complete";
  const registry = (destination, product = "pasofi", platform = "web") =>
    JSON.stringify({ [product]: { [platform]: { "pasofi-hotspot": destination } } });
  const key = returnKey("pasofi", "web", "user", "pasofi-hotspot");
  assert.equal(registrationReturns(account, registry(production)).get(key), production);
  assert.equal(registrationReturns(env.origin, registry(stage)).get(key), stage);
  for (const invalid of [
    registry(stage),
    registry(production.replace("https://", "http://")),
    registry(production.replace("/?", "/connect?")),
    registry(production + "&return=other"),
    registry(production + "#other"),
    registry(production, "farmer"),
    registry(production, "pasofi", "ios"),
    registry(production, "pasofi", "android"),
  ]) assert.throws(() => registrationReturns(account, invalid), /pasofi-hotspot landing/);
  assert.throws(() => registrationReturns(env.origin, registry(production)), /pasofi-hotspot landing/);
  assert.throws(() => registrationReturns(env.origin, registry(stage + "&state=fixture")), /pasofi-hotspot landing/);

  const { call } = await fixture(t, { registrationReturns: registrationReturns(account) });
  const entry = "/register?product=pasofi&platform=web&audience=user&entry=pasofi-hotspot";
  const result = await call(entry);
  assert.equal(result.status, 503, "an unconnected product cannot offer the captive signup entry");
  for (const invalid of [
    entry.replace("product=pasofi", "product=farmer"),
    entry.replace("platform=web", "platform=ios"),
    entry.replace("platform=web", "platform=android"),
    entry.replace("audience=user", "audience=admin"),
    entry + "&entry=pasofi-hotspot",
  ]) assert.equal((await call(invalid)).status, 400, invalid);
});

test("a separate Account environment requires its own exact infrastructure landing", () => {
  const configured = destination => JSON.stringify({ portal: { web: { infrastructure: destination } } });
  const stage = "https://infrastructure-staging.onesa.test/access-requested";
  assert.equal(registrationReturns(env.origin, configured(stage)).get("portal/web/admin/infrastructure"), stage);
  for (const invalid of [
    "https://it-infrastructure.onesa.eu/access-requested",
    "http://infrastructure-staging.onesa.test/access-requested",
    stage + "?",
    stage + "#",
    stage + "/",
    stage.replace("https://", "https://person@"),
  ]) assert.throws(() => registrationReturns(env.origin, configured(invalid)));
});

test("infrastructure signup resumes after verified email and requests only pending Portal administrator access", async t => {
  const audience = "https://api.portal.onesa.test";
  const client = "infrastructure-client";
  const resources = new Map(env.resources);
  resources.set(audience, { product: "portal", clients: [client] });
  const { call, store, setRedeem } = await fixture(t, {
    resources, registrationReturns: registrationReturns("https://account.onesa.eu"), verification: {},
  });
  const portal = "/register?product=portal&audience=admin&platform=web";
  const infrastructure = portal + "&entry=infrastructure";
  for (const path of [
    portal + "&entry=",
    portal + "&entry=https%3A%2F%2Fother.onesa.test",
    infrastructure + "&entry=infrastructure",
    "/register?product=portal&audience=user&entry=infrastructure",
    "/register?product=portal&audience=admin&platform=ios&entry=infrastructure",
    "/register?product=farmer&audience=admin&entry=infrastructure",
    "/register?audience=admin&entry=infrastructure",
    "/login?entry=infrastructure",
  ]) {
    const rejected = await call(path);
    assert.equal(rejected.status, 400, path);
    assert.equal(rejected.headers.has("set-cookie"), false, path);
  }

  const jar = new Map();
  async function visit(path) {
    const response = await call(path, "GET", undefined, { cookie: [...jar.values()].join("; ") });
    for (const header of response.headers.getSetCookie()) {
      const pair = header.split(";")[0];
      const key = pair.slice(0, pair.indexOf("="));
      if (header.includes("Max-Age=0")) jar.delete(key);
      else jar.set(key, pair);
    }
    return response;
  }
  async function start(path) {
    const response = await visit(path);
    assert.equal(response.status, 303);
    return new URL(response.headers.get("location")).searchParams.get("state");
  }
  const callback = state => visit("/callback?code=fixture&state=" + state);
  const applicant = { iss: env.issuer, sub: "oidc|infrastructure-applicant", email: "infrastructure@onesa.test" };
  setRedeem(async () => ({ ...applicant, email_verified: false }));
  const beforeVerification = await start(infrastructure);
  const unverified = await callback(beforeVerification);
  assert.equal(unverified.status, 403);
  assert.match(await unverified.text(), /entry=infrastructure&amp;email_verification=resend/);
  assert.equal(store.lookup(env.issuer, applicant.sub), undefined);

  const resumePath = "/account/registration/resume";
  const continuePath = "/login?audience=admin&product=portal&platform=web&entry=infrastructure&email_verification=continue";
  assert.equal((await visit(resumePath)).headers.get("location"), continuePath);
  const portalState = await start(portal);
  const choices = await (await visit(resumePath)).text();
  assert.match(choices, /IT Infrastructure Dashboard administrator sign-up on the web/);
  assert.match(choices, /Company Portal administrator sign-up on the web/);
  const resumeState = await start(continuePath);
  setRedeem(async () => ({ ...applicant, email_verified: true }));
  assert.equal((await callback(resumeState)).headers.get("location"), "https://it-infrastructure.onesa.eu/access-requested");
  const account = store.lookup(env.issuer, applicant.sub);
  assert.equal(account.status, "pending");
  assert.deepEqual([...productAdministratorRequests(store.db, account.id)], [["portal", "pending"]]);
  assert.equal(registrations(store.db, account.id).size, 0);
  assert.equal(store.activeProductAdministrator(account.id, "portal"), undefined);
  assert.equal(store.activeGrant(account.id, "portal"), undefined);
  const decision = await call("/internal/decision", "POST", JSON.stringify({ subject: applicant.sub, audience, client }),
    { authorization: "Bearer " + env.policyKey });
  assert.equal(decision.status, 403);
  assert.equal((await callback(portalState)).headers.get("location"), "https://portal.onesa.eu/account/registered?audience=admin");
  assert.equal(store.lookup(env.issuer, applicant.sub).revision, account.revision);
  assert.equal((await visit(resumePath)).headers.get("location"), "/account");
});

test("verification and expired login retry resume the original product across two open registration tabs", async t => {
  const registry = registrationReturns("https://auth.onesa.eu");
  const { call, store, setRedeem } = await fixture(t, {
    registrationReturns: registry, connection: "Onesa-Database",
  });
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const jar = new Map();
  function remember(response) {
    for (const header of response.headers.getSetCookie()) {
      const pair = header.split(";")[0];
      const key = pair.slice(0, pair.indexOf("="));
      if (header.includes("Max-Age=0")) jar.delete(key);
      else jar.set(key, pair);
    }
  }
  async function visit(path) {
    const response = await call(path, "GET", undefined, { cookie: [...jar.values()].join("; ") });
    remember(response);
    return response;
  }
  const start = async path => new URL((await visit(path)).headers.get("location")).searchParams.get("state");
  const signIn = state => visit("/callback?code=fixture&state=" + state);
  const farmer = await start("/register?product=farmer&platform=ios&audience=admin");
  const registration = await visit("/register?product=drone");
  const authorize = new URL(registration.headers.get("location"));
  const drone = authorize.searchParams.get("state");
  assert.equal(authorize.searchParams.get("connection"), "Onesa-Database");
  assert.ok(registration.headers.getSetCookie().some(header =>
    header.startsWith("__Host-onesa-flow-" + drone + "=") && header.endsWith("Max-Age=900")));
  const chooser = await visit("/account/registration/resume");
  assert.equal(chooser.status, 200);
  const choices = await chooser.text();
  assert.match(choices, /Onesa Farmer administrator sign-up in the iPhone or iPad app/);
  assert.match(choices, /Onesa Drone sign-up on the web/);
  setRedeem(async () => ({ iss: env.issuer, sub: "oidc|pilot", email: "pilot@onesa.test", email_verified: false }));
  const verify = await signIn(farmer);
  assert.equal(verify.status, 403);
  assert.match(await verify.text(), /audience=admin&amp;product=farmer&amp;platform=ios/);
  setRedeem(async () => ({ iss: env.issuer, sub: "oidc|pilot", email: "pilot@onesa.test", email_verified: true }));
  now += 7 * 60 * 1000;
  assert.equal((await signIn(drone)).headers.get("location"), registry.get("drone/web/user"));
  const resumed = await visit("/account/registration/resume?iss=" + encodeURIComponent(env.issuer));
  assert.equal(resumed.headers.get("location"), "/login?audience=admin&product=farmer&platform=ios&email_verification=continue");
  const newState = await start(resumed.headers.get("location"));
  store.run("UPDATE challenges SET expires=0 WHERE state=?", newState);
  const expired = await signIn(newState);
  assert.equal(expired.status, 400);
  assert.match(await expired.text(), /audience=admin&amp;product=farmer&amp;platform=ios/);
  const finalState = await start((await visit("/account/registration/resume")).headers.get("location"));
  assert.equal((await signIn(finalState)).headers.get("location"), registry.get("farmer/ios/admin"));
  const account = store.lookup(env.issuer, "oidc|pilot");
  assert.equal(store.activeGrant(account.id, "drone").role, "viewer");
  assert.equal(store.activeGrant(account.id, "farmer"), undefined);
  assert.deepEqual([...productAdministratorRequests(store.db, account.id)], [["farmer", "pending"]]);
  assert.equal(registrations(store.db, account.id).size, 0);
  assert.equal((await visit("/account/registration/resume")).headers.get("location"), "/account");
});

test("verified product registration grants ordinary access only to the originating self-service product", async t => {
  const resources = new Map(env.resources);
  resources.set("https://api.factory.onesa.test", { product: "factory", clients: ["factory-web"] });
  const { call, store, login, setRedeem, admin } = await fixture(t, {
    resources, registrationReturns: registrationReturns("https://account.onesa.eu"),
  });
  await login("link-only", "/account?product=farmer&enrollment=user");
  const linkOnly = store.lookup(env.issuer, "oidc|link-only");
  assert.equal(store.activeGrant(linkOnly.id, "farmer"), undefined);
  const identity = name => ({ iss: env.issuer, sub: "oidc|" + name, email: name + "@onesa.test", email_verified: true });
  const signup = async (product, name) => {
    setRedeem(async () => identity(name));
    const started = await call("/register?product=" + product);
    const state = new URL(started.headers.get("location")).searchParams.get("state");
    const cookie = started.headers.getSetCookie().map(value => value.split(";")[0]).join("; ");
    return call("/callback?code=fixture&state=" + state, "GET", undefined, { cookie });
  };
  const decide = (name, audience, client) => call("/internal/decision", "POST",
    JSON.stringify({ subject: "oidc|" + name, audience, client }), { authorization: "Bearer " + env.policyKey });
  const done = await signup("farmer", "farmer-signup");
  assert.equal(done.headers.get("location"), "https://farmer.onesa.eu/auth/registration/complete");
  const farmer = store.lookup(env.issuer, "oidc|farmer-signup");
  assert.equal(farmer.status, "active");
  assert.deepEqual(await (await decide("farmer-signup", "https://api.farmer.onesa.eu", "farmer-web")).json(),
    { user_id: farmer.id, product: "farmer", roles: ["user"] });
  assert.equal((await decide("farmer-signup", "https://api.factory.onesa.test", "factory-web")).status, 403);
  assert.equal((await decide("farmer-signup", "https://api.docs.onesa.eu", "docs-web")).status, 403);
  assert.deepEqual([...registrations(store.db, farmer.id)], []);
  const cookie = done.headers.getSetCookie().find(value => value.startsWith("__Host-onesa-session=")).split(";")[0];
  const html = await (await call("/account", "GET", undefined, { cookie })).text();
  assert.match(html, /<!--email_off-->farmer-signup@onesa\.test<!--\/email_off-->/);
  assert.match(html, /Onesa Farmer<\/strong>[\s\S]*?Approved · User[\s\S]*?Open Onesa Farmer/);
  assert.match(html, /<option value="factory">Onesa Factory<\/option>/);
  assert.doesNotMatch(html, /href="\/admin"/);
  await signup("farmer", "farmer-signup");
  assert.equal(store.lookup(env.issuer, "oidc|farmer-signup").revision, farmer.revision);
  store.change(admin.id, farmer.id, farmer.revision, { kind: "grant", product: "farmer", role: "user", status: "revoked" });
  await signup("farmer", "farmer-signup");
  assert.equal((await decide("farmer-signup", "https://api.farmer.onesa.eu", "farmer-web")).status, 403);

  assert.equal((await signup("internal-documents", "docs-signup")).status, 303);
  const docs = store.lookup(env.issuer, "oidc|docs-signup");
  assert.equal(docs.status, "active");
  assert.equal(store.one("SELECT status FROM grants WHERE id=? AND product='internal-documents'", docs.id).status, "pending");
  assert.equal((await decide("docs-signup", "https://api.docs.onesa.eu", "docs-web")).status, 403);

  const old = store.register(env.issuer, "oidc|previous-member", "previous-member@onesa.test");
  store.change(admin.id, old.id, old.revision, { kind: "grant", product: "factory", role: "administrator", status: "active" });
  assert.equal((await signup("farmer", "previous-member")).status, 303);
  assert.equal(store.lookup(env.issuer, "oidc|previous-member").status, "pending");
  assert.equal((await decide("previous-member", "https://api.factory.onesa.test", "factory-web")).status, 403);
});

test("a pending verified account can request a single product's administrator access and get an independent decision", async t => {
  const resources = new Map(env.resources);
  resources.set("https://api.factory.onesa.test", { product: "factory", clients: ["factory-web"] });
  const { call, store, login } = await fixture(t, { resources });
  const member = await login("requesting-admin", "/account", 0);
  const actor = store.lookup(env.issuer, "oidc|requesting-admin");
  const memberHeaders = { cookie: member.cookie, origin: env.origin };
  const account = () => call("/account", "GET", undefined, memberHeaders);
  const html = await (await account()).text();
  assert.doesNotMatch(html, /Request administrator access<\/button>/);
  const csrf = html.match(/name="csrf" value="([^"]+)"/)[1];
  const request = (product, headers = memberHeaders, token = csrf) => call("/account/enrollment", "POST",
    new URLSearchParams({ product, tier: "admin", csrf: token }), headers);
  const expired = await request("farmer", { origin: env.origin });
  assert.equal(expired.status, 401);
  assert.match(await expired.text(), /Sign in to continue/);
  const stale = await request("farmer", memberHeaders, "invalid");
  assert.equal(stale.status, 403);
  assert.match(await stale.text(), /Reload your account/);
  assert.equal((await request("farmer", { ...memberHeaders, origin: "https://outside.test" })).status, 403);
  assert.equal((await request("identity")).status, 400);
  assert.deepEqual([...productAdministratorRequests(store.db, actor.id)], []);

  const accepted = await request("farmer");
  assert.equal(accepted.status, 303);
  assert.equal(accepted.headers.get("location"), "/account#access-farmer");
  assert.match(await (await account()).text(), /Onesa Farmer<\/strong>[\s\S]*?Administrator request pending/);
  assert.equal((await request("farmer")).status, 303);
  assert.deepEqual([...productAdministratorRequests(store.db, actor.id)], [["farmer", "pending"]]);
  assert.equal(store.lookup(env.issuer, "oidc|requesting-admin").revision, actor.revision + 1);
  assert.equal(store.lookup(env.issuer, "oidc|requesting-admin").status, "pending");
  assert.equal((await request("factory")).status, 303);
  const decide = (audience, client) => call("/internal/decision", "POST",
    JSON.stringify({ subject: "oidc|requesting-admin", audience, client }),
    { authorization: "Bearer " + env.policyKey });
  const farmerDecision = () => decide("https://api.farmer.onesa.eu", "farmer-web");
  assert.equal((await farmerDecision()).status, 403);
  assert.equal((await call("/admin?product=farmer", "GET", undefined, memberHeaders)).status, 403);

  function review(headers, csrf, product, status, revision) {
    return call("/admin/change", "POST", new URLSearchParams({
      csrf, product, status, revision, kind: "product-administrator-review", id: actor.id,
    }), headers);
  }
  const currentRevision = () => store.lookup(env.issuer, "oidc|requesting-admin").revision;
  const admin = await login("identity-admin");
  const adminHeaders = { cookie: admin.cookie, origin: env.origin };
  const central = await call("/admin?id=" + actor.id, "GET", undefined, adminHeaders);
  assert.match(await central.text(), /Review Onesa Farmer administrator request/);
  const reviewPage = await call("/admin?product=farmer", "GET", undefined, adminHeaders);
  assert.equal(reviewPage.status, 200);
  const reviewHtml = await reviewPage.text();
  assert.match(reviewHtml, /Pending administrator requests[\s\S]*requesting-admin@onesa\.test[\s\S]*Approve administrator access/);
  const adminCsrf = reviewHtml.match(/name="csrf" value="([^"]+)"/)[1];
  const denied = await review(memberHeaders, csrf, "farmer", "active", currentRevision());
  assert.equal(denied.status, 403);
  const oldAdmin = await login("identity-admin", "/admin", Date.now() - 360000);
  const oldHeaders = { cookie: oldAdmin.cookie, origin: env.origin };
  const oldCsrf = store.one("SELECT csrf FROM sessions WHERE hash=?", digest(oldAdmin.cookie.split("=")[1])).csrf;
  assert.equal((await review(oldHeaders, oldCsrf, "farmer", "active", currentRevision())).status, 403);
  const revision = currentRevision();
  assert.equal((await review(adminHeaders, adminCsrf, "farmer", "active", revision)).status, 303);
  assert.equal((await review(adminHeaders, adminCsrf, "farmer", "rejected", revision)).status, 409);
  assert.equal((await review(adminHeaders, adminCsrf, "factory", "rejected", currentRevision())).status, 303);
  assert.equal((await request("factory")).status, 303);
  assert.deepEqual(await (await farmerDecision()).json(),
    { user_id: actor.id, product: "farmer", roles: ["administrator"], require_mfa: true });
  assert.equal((await decide("https://api.factory.onesa.test", "factory-web")).status, 403);
  assert.equal(productAdministratorRequests(store.db, actor.id).get("factory"), "rejected");
  assert.match(await (await account()).text(), /Administrator approved/);
});

test("protected entry offers normal signup and queues staff access only on an explicit verified request", async t => {
  const audience = "https://api.pasofi.mobile.onesa.eu";
  const { store, call, login, setRedeem } = await fixture(t, {
    resources: new Map([[audience, { product: "pasofi", clients: ["pasofi-web"] }]]),
  });
  const path = "/access?product=pasofi&role=agent";
  const subject = "auth0|k0-test-applicant";
  const applicant = () => store.lookup(env.issuer, subject);
  const decide = () => call("/internal/decision", "POST", JSON.stringify({
    subject, audience, client: "pasofi-web",
  }), { authorization: "Bearer " + env.policyKey });
  assert.equal((await call("/access?product=pasofi&role=platform")).status, 404);
  assert.match(await (await call(path)).text(), /Create an Onesa account/);
  const returnPath = "/register?return=" + encodeURIComponent(path);
  setRedeem(async () => ({ iss: env.issuer, sub: subject, email: "agent@example.test", email_verified: true }));
  const started = await call(returnPath);
  const params = new URL(started.headers.get("location")).searchParams;
  assert.equal(params.get("screen_hint"), "signup");
  assert.equal(params.get("ext-onesa-product"), "pasofi");
  const response = await call("/callback?code=fixture&state=" + params.get("state"), "GET", undefined,
    { cookie: started.headers.getSetCookie()[0].split(";")[0] });
  assert.equal(response.headers.get("location"), path);
  assert.equal(applicant().status, "active");
  assert.equal(store.staffRequest(applicant().id), undefined);
  assert.deepEqual([...productAdministratorRequests(store.db, applicant().id)], []);
  const headers = { origin: env.origin, cookie: response.headers.getSetCookie()[0].split(";")[0] };
  const form = await (await call(path, "GET", undefined, headers)).text();
  const csrf = form.match(/name="csrf" value="([^"]+)"/)[1];
  assert.equal((await call(path, "POST", new URLSearchParams({ csrf }), { ...headers, origin: "https://outside.test" })).status, 403);
  assert.equal((await call(path, "POST", new URLSearchParams({ csrf }), headers)).status, 303);
  const revision = applicant().revision;
  assert.equal((await call(path, "POST", new URLSearchParams({ csrf }), headers)).status, 303);
  assert.equal(applicant().revision, revision);
  assert.equal(store.staffRequest(applicant().id), "pending");
  assert.equal((await decide()).status, 403);
  setRedeem();
  const reviewer = await login("identity-admin");
  const viewer = { origin: env.origin, cookie: reviewer.cookie };
  const panel = await (await call("/admin?product=pasofi", "GET", undefined, viewer)).text();
  assert.match(panel, /Approve staff access/);
  const reviewerCsrf = panel.match(/name="csrf" value="([^"]+)"/)[1];
  const review = (status, browser = viewer, token = reviewerCsrf) => call("/admin/change", "POST",
    new URLSearchParams({ kind: "product-staff-review", product: "pasofi", id: applicant().id,
      revision: String(applicant().revision), status, csrf: token }), browser);
  assert.equal((await review("active", headers, csrf)).status, 403);
  assert.equal((await review("active")).status, 303);
  assert.equal(store.staffRequest(applicant().id), "active");
  assert.equal((await (await decide()).json()).require_mfa, true);
  store.register(env.issuer, subject, "agent@example.test", "", "user", "pasofi");
  assert.deepEqual((await (await decide()).json()).roles, ["customer", "agent"]);
  assert.equal((await review("revoked")).status, 303);
  assert.deepEqual((await (await decide()).json()).roles, ["customer"]);
  // Removed access can be restored by an administrator, or asked for again.
  assert.match(await (await call("/admin?product=pasofi", "GET", undefined, viewer)).text(), /Restore staff access/);
  assert.equal((await review("active")).status, 303);
  assert.equal(store.staffRequest(applicant().id), "active");
  assert.deepEqual((await (await decide()).json()).roles, ["customer", "agent"]);
  assert.equal((await review("revoked")).status, 303);
  const removed = await (await call(path, "GET", undefined, headers)).text();
  assert.match(removed, /Signed in as <strong><!--email_off-->agent@example\.test<!--\/email_off--><\/strong>/);
  assert.match(removed, /Access removed/);
  assert.match(removed, /Request staff access again/);
  // Every signed-in page has Sign out in its header; signed-out pages don't.
  assert.match(removed, /<nav aria-label="Account">[\s\S]*?<form method="post" action="\/logout">[\s\S]*?<button class="header-sign-out">Sign out<\/button><\/form><\/nav>/);
  assert.match(await (await call("/account", "GET", undefined, headers)).text(), /<button class="header-sign-out">Sign out<\/button>/);
  assert.doesNotMatch(await (await call(path)).text(), /<button class="header-sign-out">/);
  // The account page shows the removed staff access and how to ask again.
  const accountPage = await (await call("/account", "GET", undefined, headers)).text();
  assert.match(accountPage, /Staff access removed/);
  assert.match(accountPage, /href="\/access\?product=pasofi&amp;role=agent">Request staff access again</);
  assert.equal((await call(path, "POST", new URLSearchParams({ csrf }), headers)).status, 303);
  assert.equal(store.staffRequest(applicant().id), "pending");
  assert.match(await (await call("/admin?product=pasofi", "GET", undefined, viewer)).text(), /Approve staff access/);
  assert.equal((await review("rejected")).status, 303);
  assert.match(await (await call(path, "GET", undefined, headers)).text(), /Request staff access again/);
  assert.equal((await call(path, "POST", new URLSearchParams({ csrf }), headers)).status, 303);
  assert.equal(store.staffRequest(applicant().id), "pending");
});

test("one verified signup and independent review give product-scoped user or admin access", async t => {
  const resources = new Map([...accountProducts.keys()].map(product =>
    ["https://" + product + ".test", { product, clients: [product], ...(["factory", "farmer", "logistics"].includes(product) ? { sharedAdminRole: "admin" } : {}) }]));
  const { call, store, login, setRedeem, admin } = await fixture(t, { resources });
  const administrator = await login("identity-admin");
  const adminHeaders = { cookie: administrator.cookie, origin: env.origin };
  for (const tier of ["user", "admin"]) {
    const subject = "oidc|new-" + tier;
    const email = "new-" + tier + "@onesa.test";
    const apply = async (verified, route) => {
      setRedeem(async () => ({ iss: env.issuer, sub: subject, email, email_verified: verified }));
      const started = await call(route);
      const state = new URL(started.headers.get("location")).searchParams.get("state");
      return call("/callback?code=fixture&state=" + state, "GET", undefined, {
        cookie: started.headers.getSetCookie()[0].split(";")[0],
      });
    };
    const signup = "/register?audience=" + tier;
    const unverified = await apply(false, signup);
    assert.equal(unverified.status, 403);
    const retry = (await unverified.text()).match(/href="(\/login\?audience=[^"]+)"/)[1].replaceAll("&amp;", "&");
    assert.equal(retry, "/login?audience=" + tier + "&email_verification=continue");
    assert.equal(store.lookup(env.issuer, subject), undefined);
    const done = await apply(true, retry);
    assert.equal(done.status, 303);
    assert.equal(done.headers.get("location"), "/account");
    const account = store.lookup(env.issuer, subject);
    assert.equal(registrations(store.db, account.id).get(tier), "pending");
    async function decide(product, client = product) {
      return call("/internal/decision", "POST", JSON.stringify({ subject, audience: "https://" + product + ".test", client }),
        { authorization: "Bearer " + env.policyKey });
    }
    assert.equal((await decide("ai")).status, 403);
    async function change(kind, status) {
      const page = await (await call("/admin?id=" + account.id, "GET", undefined, adminHeaders)).text();
      assert.ok(page.includes('name="tier" value="' + tier + '"'));
      const csrf = page.match(/name="csrf" value="([^"]+)"/)[1];
      const revision = store.lookup(env.issuer, subject).revision;
      return call("/admin/change", "POST", new URLSearchParams({ id: account.id, revision, csrf, kind, tier, status }), adminHeaders);
    }
    assert.equal((await change("status", "active")).status, 303);
    assert.equal((await decide("ai")).status, 403);
    assert.equal((await change("registration", "active")).status, 303);
    assert.equal((await decide("ai", "other-product")).status, 403);
    for (const [product, entry] of accountProducts) {
      const response = await decide(product);
      if (product === "internal-documents" || product === "security" || (product === "portal" && tier === "user")) {
        assert.equal(response.status, 403);
      } else {
        assert.equal(response.status, 200, product);
        const decision = await response.json();
        assert.equal(decision.user_id, account.id);
        assert.deepEqual(decision.roles, [tier === "admin" ? "administrator" : entry.role]);
        assert.equal(Boolean(decision.require_mfa), tier === "admin");
        assert.equal(Boolean(decision.portal_staff_registration), tier === "admin" && product === "portal");
      }
    }
    store.requestAccess(account.id, "ai");
    assert.equal(store.one("SELECT 1 FROM grants WHERE id=? AND product='ai'", account.id), undefined);
    assert.equal((await decide("ai")).status, 200);
    assert.equal(store.activeGrant(account.id, "identity"), undefined);
    const current = () => store.lookup(env.issuer, subject).revision;
    if (tier === "admin") {
      const resource = resources.get("https://factory.test");
      delete resource.sharedAdminRole;
      assert.deepEqual((await (await decide("factory")).json()).roles, ["user"]);
      resource.sharedAdminRole = "admin";
      store.change(admin.id, account.id, current(), { kind: "grant", product: "portal", role: "administrator", status: "active" });
      assert.equal((await (await decide("portal")).json()).portal_staff_registration, undefined);
    }
    store.change(admin.id, account.id, current(), { kind: "grant", product: "drone", role: "viewer", status: "revoked" });
    await apply(true, signup);
    assert.equal((await decide("drone")).status, 403);
    assert.equal((await change("registration", "revoked")).status, 303);
    await apply(true, signup);
    assert.equal(registrations(store.db, account.id).get(tier), "revoked");
    assert.equal((await decide("ai")).status, 403);
  }
  assert.equal((await call("/register?audience=other")).status, 400);
  assert.equal((await call("/register?audience=user&audience=admin")).status, 400);
});

test("self-service requests preserve account ownership and require an independent approval", async (t) => {
  const { call, store, login, admin } = await fixture(t);
  const first = await login("portal-member", "/account");
  const subject = "oidc|portal-member";
  const account = store.lookup(env.issuer, subject);
  const accountPage = () => call("/account", "GET", undefined, { cookie: first.cookie });
  const html = await (await accountPage()).text();
  assert.match(html, /still needs to approve your account/);
  assert.match(html, /<option value="farmer">Onesa Farmer<\/option>/);
  const csrf = html.match(/name="csrf" value="([^"]+)"/)[1];
  const request = (product, token = csrf, origin = env.origin) =>
    call("/account/access", "POST", new URLSearchParams({ product, csrf: token, role: "admin", id: admin.id }),
      { cookie: first.cookie, origin });
  const decide = () => call("/internal/decision", "POST", JSON.stringify({
    subject, audience: "https://api.farmer.onesa.eu", client: "farmer-web",
  }), { authorization: "Bearer " + env.policyKey });

  assert.equal((await request("farmer", "bad-token")).status, 403);
  assert.equal((await request("farmer", csrf, "https://elsewhere.test")).status, 403);
  assert.equal((await request("identity")).status, 400);
  assert.equal((await request("robot")).status, 400);
  const asked = await request("farmer");
  assert.equal(asked.status, 303);
  assert.equal(asked.headers.get("location"), "/account");
  assert.equal((await request("farmer")).status, 303);
  assert.equal(store.lookup(env.issuer, subject).revision, 2);
  assert.equal(store.one("SELECT count(*) AS n FROM audit WHERE action='request-product-access'").n, 1);
  assert.deepEqual({ ...store.one("SELECT role,status FROM grants WHERE id=? AND product='farmer'", account.id) },
    { role: "user", status: "pending" });
  assert.equal(store.one("SELECT 1 FROM grants WHERE id=? AND product='farmer'", admin.id), undefined);
  assert.match(await (await accountPage()).text(), /Onesa Farmer<\/strong>[\s\S]*?Awaiting approval/);
  assert.equal((await decide()).status, 403);
  store.change(admin.id, account.id, 2, { kind: "status", status: "active" });
  assert.equal((await decide()).status, 403);
  store.change(admin.id, account.id, 3, { kind: "grant", product: "farmer", role: "user", status: "active" });
  assert.deepEqual(await (await decide()).json(), { user_id: account.id, product: "farmer", roles: ["user"] });
  store.change(admin.id, account.id, 4, { kind: "grant", product: "farmer", role: "user", status: "revoked" });
  assert.equal((await request("farmer")).status, 303);
  assert.equal((await decide()).status, 403);
  assert.equal(store.lookup(env.issuer, subject).revision, 5);
  store.change(admin.id, account.id, 5, { kind: "grant", product: "engineering-documents", role: "viewer", status: "active" });
  assert.equal((await request("internal-documents")).status, 303);
  assert.equal(store.one("SELECT 1 FROM grants WHERE id=? AND product='internal-documents'", account.id), undefined);
  assert.match(await (await accountPage()).text(), /Internal Documents \(Engineering\)/);
  await login("portal-member", "/account");
  assert.equal(store.lookup(env.issuer, subject).id, account.id);
});

test("an administrator reviews each displayed access request with its recorded role", async (t) => {
  const { store, call, login } = await fixture(t);
  const member = store.register(env.issuer, "oidc|member", "member@onesa.test");
  store.requestAccess(member.id, "farmer");
  store.requestAccess(member.id, "internal-documents");
  const admin = await login("identity-admin");
  const headers = { cookie: admin.cookie, origin: env.origin };
  const page = async () => (await call("/admin?id=" + member.id, "GET", undefined, headers)).text();
  function requestForm(html, assignment) {
    const form = [...html.matchAll(/<form\b[^>]*>([\s\S]*?)<\/form>/g)].map(match => match[1])
      .find(markup => markup.includes('name="assignment" value="' + assignment + '"'));
    assert.ok(form?.includes('name="kind" value="review"'));
    const fields = new URLSearchParams();
    for (const input of form.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g))
      fields.set(input[1], input[2]);
    return { fields, form };
  }
  async function submit({ fields, form }, status) {
    assert.ok(form.includes('<button name="status" value="' + status + '">'));
    const body = new URLSearchParams(fields);
    body.set("status", status);
    return call("/admin/change", "POST", body, headers);
  }
  const html = await page();
  assert.match(html, /<select name="assignment" required><option value="" disabled selected>/);
  const farmer = requestForm(html, "farmer/user");
  assert.equal((await submit(farmer, "active")).status, 303);
  assert.equal((await submit(farmer, "rejected")).status, 409);
  const docs = requestForm(await page(), "internal-documents/viewer");
  assert.equal((await submit(docs, "rejected")).status, 303);
  assert.deepEqual(store.all("SELECT product,role,status FROM grants WHERE id=? ORDER BY product", member.id)
    .map(row => ({ ...row })), [
    { product: "farmer", role: "user", status: "active" },
    { product: "internal-documents", role: "viewer", status: "rejected" },
  ]);
  assert.equal(store.lookup(env.issuer, "oidc|member").status, "pending");
  assert.doesNotMatch(await page(), /name="kind" value="review"/);
});

test("Onesa Intranet groups its entry points and requests both scopes without granting either", async (t) => {
  const resources = new Map(env.resources);
  resources.set("https://api.portal.onesa.test", { product: "portal", clients: ["portal-web"] });
  const registrationReturns = new Map([
    [returnKey("portal", "web", "user"), "https://portal.onesa.test/account/registered"],
    [returnKey("internal-documents", "web", "user"), "https://docs.internal.onesa.test/registration/return"],
  ]);
  const { call, store, login, admin } = await fixture(t, { resources, registrationReturns });
  const member = await login("intranet-member", "/account");
  const account = () => store.lookup(env.issuer, "oidc|intranet-member");
  const headers = { cookie: member.cookie, origin: env.origin };
  const dashboard = async () => (await call("/account", "GET", undefined, headers)).text();
  const initial = await dashboard();
  assert.equal((initial.match(/<option value="intranet">Onesa Intranet<\/option>/g) ?? []).length, 1);
  assert.doesNotMatch(initial, /<option value="(?:portal|internal-documents)">/);
  const csrf = initial.match(/name="csrf" value="([^"]+)"/)[1];
  const request = (path, form = {}) => call(path, "POST", new URLSearchParams({ product: "intranet", csrf, ...form }), headers);

  assert.equal((await request("/account/access")).status, 303);
  const expected = ["internal-documents", "portal"];
  const grants = () => store.all("SELECT product,role,status FROM grants WHERE id=? ORDER BY product", account().id);
  assert.deepEqual(grants().map(({product, role, status}) => [product, role, status]),
    expected.map(product => [product, "viewer", "pending"]));
  assert.equal((await request("/account/enrollment", {tier: "admin"})).headers.get("location"), "/account#access-intranet");
  assert.equal(productAdministratorRequests(store.db, account().id).get("portal"), "pending");
  assert.equal(productAdministratorRequests(store.db, account().id).get("internal-documents"), "pending");
  const revision = account().revision;
  await request("/account/access");
  await request("/account/enrollment", {tier: "admin"});
  assert.equal(account().revision, revision);

  store.change(admin.id, account().id, account().revision, {kind: "status", status: "active"});
  store.change(admin.id, account().id, account().revision, {kind: "grant", product: "portal", role: "viewer", status: "active"});
  store.change(admin.id, account().id, account().revision, {kind: "grant", product: "internal-documents", role: "viewer", status: "revoked"});
  const page = await dashboard();
  assert.match(page, /<li id="access-intranet"><strong>Onesa Intranet<\/strong>.*id="access-portal".*Open Portal.*id="access-internal-documents".*Access removed/);
  assert.doesNotMatch(page, /href="https:\/\/docs\.internal\.onesa\.test\/registration\/return"/);
  await request("/account/access");
  assert.equal(grants().find(g => g.product === "internal-documents").status, "revoked");
});

test("Identity UI changes grant, revocation and suspension at next issuance; resources scoped to client/audience", async (t) => {
  const { store, call, login } = await fixture(t),
    a = await login("identity-admin"),
    user = store.register(env.issuer, "auth0|u", "operator@onesa.test");
  assert.equal(a.url, "/admin");
  const adminPage = await call("/admin", "GET", undefined, { cookie: a.cookie });
  // Chromium sends Origin: null for same-origin forms under no-referrer.
  assert.equal(adminPage.headers.get("referrer-policy"), "same-origin");
  const html = await adminPage.text();
  assert.match(html, /Identity administration/);
  const csrf = html.match(/name="csrf" value="([^"]+)"/)[1];
  const mutate = (revision, kind, status, assignment) =>
    call(
      "/admin/change",
      "POST",
      new URLSearchParams({
        id: user.id,
        revision: String(revision),
        csrf,
        kind,
        status,
        assignment,
      }),
      { cookie: a.cookie, origin: env.origin },
    );
  const decision = (
    client = "docs-web",
    audience = "https://api.docs.onesa.eu",
  ) =>
    call(
      "/internal/decision",
      "POST",
      JSON.stringify({ subject: "auth0|u", audience, client }),
      { authorization: "Bearer " + env.policyKey },
    );
  assert.equal((await decision()).status, 403);
  assert.equal((await mutate(1, "status", "active", "")).status, 303);
  assert.equal(
    (await mutate(2, "grant", "active", "engineering-documents/editor")).status,
    303,
  );
  assert.deepEqual(await (await decision()).json(), {
    user_id: user.id,
    product: "engineering-documents",
    roles: ["editor"],
    require_mfa: true,
  });
  assert.equal((await decision("farmer-web")).status, 403);
  assert.equal(
    (await decision("farmer-web", "https://api.farmer.onesa.eu")).status,
    403,
  );
  assert.equal(
    (await mutate(2, "grant", "revoked", "engineering-documents/editor"))
      .status,
    409,
  );
  assert.equal(
    (await mutate(3, "grant", "revoked", "engineering-documents/editor"))
      .status,
    303,
  );
  assert.equal((await decision()).status, 403);
  assert.equal((await mutate(4, "grant", "active", "engineering-documents/editor")).status, 303);
  assert.equal((await mutate(5, "grant", "active", "internal-documents/viewer")).status, 303);
  assert.deepEqual(await (await decision()).json(), {user_id:user.id,product:"internal-documents",roles:["viewer"],require_mfa:true});
  assert.equal((await mutate(6, "grant", "revoked", "internal-documents/viewer")).status, 303);
  assert.equal((await decision()).status, 403);
  assert.equal((await mutate(7, "status", "suspended", "")).status, 303);
  assert.equal((await decision(env.clientId, "")).status, 403);
});

test("product administrators manage only their product list and removals preserve ordinary access", async t => {
  const resources = new Map([
    ["https://api.factory.onesa.test", {
      product: "factory",
      clients: ["factory-web"],
      sharedAdminRole: "administrator",
    }],
    ["https://api.ai.onesa.test", { product: "ai", clients: ["ai-web"] }],
  ]);
  const { call, store, login, admin } = await fixture(t, { resources });
  const factoryAdmin = store.register(env.issuer, "oidc|factory-admin", "factory-admin@onesa.test");
  store.change(admin.id, factoryAdmin.id, factoryAdmin.revision, { kind: "status", status: "active" });
  store.change(admin.id, factoryAdmin.id, store.lookup(env.issuer, "oidc|factory-admin").revision,
    { kind: "grant", product: "factory", role: "user", status: "active" });
  store.change(admin.id, factoryAdmin.id, store.lookup(env.issuer, "oidc|factory-admin").revision,
    { kind: "product-administrator", product: "factory", status: "active" }, "factory");

  const member = store.register(env.issuer, "oidc|factory-member", "factory-member@onesa.test");
  store.change(admin.id, member.id, member.revision, { kind: "status", status: "active" });
  store.change(admin.id, member.id, store.lookup(env.issuer, "oidc|factory-member").revision,
    { kind: "grant", product: "factory", role: "user", status: "active" });

  const entry = await call("/admin?product=factory");
  assert.equal(entry.status, 303);
  assert.equal(new URL(entry.headers.get("location"), env.origin).searchParams.get("return"),
    "/admin?product=factory");
  const actor = await login("factory-admin", "/admin?product=factory");
  assert.equal(actor.url, "/admin?product=factory");
  const page = await call(actor.url, "GET", undefined, { cookie: actor.cookie });
  const html = await page.text();
  assert.equal(page.status, 200);
  assert.match(html, /Onesa Factory administrators/);
  assert.match(html, /Add administrator/);
  const csrf = html.match(/name="csrf" value="([^"]+)"/)[1];
  const add = await call("/admin/change", "POST", new URLSearchParams({
    csrf,
    kind: "product-administrator",
    product: "factory",
    status: "active",
    email: "factory-member@onesa.test",
  }), { cookie: actor.cookie, origin: env.origin });
  assert.equal(add.status, 303);
  assert.ok(store.activeProductAdministrator(member.id, "factory"));
  assert.equal(store.activeGrant(member.id, "factory").role, "user", "administrator assignment keeps the member grant");
  const audit = store.one("SELECT actor,action,detail FROM audit WHERE target=? ORDER BY seq DESC LIMIT 1", member.id);
  assert.equal(audit.actor, factoryAdmin.id);
  assert.equal(audit.action, "administrator-grant");
  assert.deepEqual(JSON.parse(audit.detail), { product: "factory", role: "administrator", status: "active" });

  const decide = () => call("/internal/decision", "POST", JSON.stringify({
    subject: "oidc|factory-member",
    audience: "https://api.factory.onesa.test",
    client: "factory-web",
  }), { authorization: "Bearer " + env.policyKey });
  const decision = await decide();
  assert.equal(decision.status, 200);
  assert.deepEqual((await decision.json()).roles, ["administrator"]);

  const crossProduct = await call("/admin/change", "POST", new URLSearchParams({
    csrf,
    kind: "product-administrator",
    product: "ai",
    status: "active",
    email: "factory-member@onesa.test",
  }), { cookie: actor.cookie, origin: env.origin });
  assert.equal(crossProduct.status, 403);
  assert.equal(store.activeProductAdministrator(member.id, "ai"), undefined);

  const refreshed = await call("/admin?product=factory", "GET", undefined, { cookie: actor.cookie });
  const refreshedHtml = await refreshed.text();
  const memberRow = refreshedHtml.slice(refreshedHtml.indexOf("factory-member@onesa.test"));
  const fields = new URLSearchParams();
  const firstForm = memberRow.match(/<form\b[^>]*>([\s\S]*?)<\/form>/)?.[1] || "";
  for (const input of firstForm.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g))
    fields.set(input[1], input[2]);
  fields.set("status", "revoked");
  const remove = await call("/admin/change", "POST", fields, { cookie: actor.cookie, origin: env.origin });
  assert.equal(remove.status, 303);
  assert.equal(store.activeProductAdministrator(member.id, "factory"), undefined);
  assert.equal(store.activeGrant(member.id, "factory").role, "user", "removing administrator leaves ordinary access intact");
  assert.deepEqual((await (await decide()).json()).roles, ["user"]);
  assert.equal(store.one("SELECT action FROM audit WHERE target=? ORDER BY seq DESC LIMIT 1", member.id).action,
    "administrator-revoke");

  const centrallyAssigned = store.register(env.issuer, "oidc|central-factory-admin", "central-factory-admin@onesa.test");
  store.change(admin.id, centrallyAssigned.id, centrallyAssigned.revision, { kind: "status", status: "active" });
  store.change(admin.id, centrallyAssigned.id, store.lookup(env.issuer, "oidc|central-factory-admin").revision,
    { kind: "grant", product: "factory", role: "administrator", status: "active" });
  const directPage = await call("/admin?product=factory", "GET", undefined, { cookie: actor.cookie });
  const directHtml = await directPage.text();
  const directRow = directHtml.slice(directHtml.indexOf("central-factory-admin<wbr>@onesa.test"));
  const directForm = directRow.match(/<form\b[^>]*>([\s\S]*?)<\/form>/)?.[1] || "";
  const directFields = new URLSearchParams();
  for (const input of directForm.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g))
    directFields.set(input[1], input[2]);
  directFields.set("status", "revoked");
  const removeDirect = await call("/admin/change", "POST", directFields, { cookie: actor.cookie, origin: env.origin });
  assert.equal(removeDirect.status, 303);
  assert.equal(store.activeGrant(centrallyAssigned.id, "factory"), undefined);
  assert.equal(store.one("SELECT action FROM audit WHERE target=? ORDER BY seq DESC LIMIT 1", centrallyAssigned.id).action,
    "administrator-revoke");
});

test("scoped product administrator grants survive an audited Identity recovery replay", () => {
  const source = openStore(":memory:");
  const restored = openStore(":memory:");
  try {
    const administrator = randomUUID();
    const snapshot = {
      version: 1,
      accounts: [{ id: administrator, email: "admin@onesa.test", status: "active", role: "member" }],
      grants: [], docs: [], registrations: [], drone_memberships: [],
    };
    for (const store of [source, restored])
      applySnapshot(store, "product-administrator-recovery", snapshot, [], env.issuer);
    source.run("INSERT INTO links VALUES(?,?,?,?)", env.issuer, "provider|product-admin", administrator, "verified");
    source.change("system:test", administrator, 1, {
      kind: "product-administrator", product: "factory", status: "active",
    }, "factory");
    const delta = rollbackDelta(source, "product-administrator-recovery");
    assert.equal(delta.changed[0].product_administrators[0].status, "active");
    replayDelta(restored, delta);
    assert.ok(restored.activeProductAdministrator(administrator, "factory"));
    assert.equal(replayDelta(restored, delta).replay, true);
    restored.run("UPDATE product_administrators SET status='revoked' WHERE id=?", administrator);
    assert.throws(() => replayDelta(restored, delta), /divergent product administrators/);
  } finally {
    source.db.close();
    restored.db.close();
  }
});

test("policy decisions reject active grants whose role is not allowed for that product", async (t) => {
  const { store, call } = await fixture(t);
  const user = store.register(env.issuer, "fixture|malformed-farmer-role", "malformed-farmer@onesa.test");
  store.change("test", user.id, 1, { kind: "status", status: "active" });
  // Simulate a malformed legacy/manual row that bypassed store.change().
  store.run(
    "INSERT INTO grants VALUES(?,?,?,?)",
    user.id,
    "farmer",
    "administrator",
    "active",
  );
  const response = await call(
    "/internal/decision",
    "POST",
    JSON.stringify({
      subject: "fixture|malformed-farmer-role",
      audience: "https://api.farmer.onesa.eu",
      client: "farmer-web",
    }),
    { authorization: "Bearer " + env.policyKey },
  );
  assert.equal(response.status, 403);
});

test("scoped authenticator verification survives other tabs and stops when the provider omits MFA", async t => {
  const { call, login, setRedeem } = await fixture(t);
  const session = await login("identity-admin", "/admin", Date.now() - 600000);
  const retry = "/step-up?return=%2Fadmin%3Fproduct%3Dpasofi";
  const initial = await call("/admin?product=pasofi", "GET", undefined, { cookie: session.cookie });
  assert.equal(initial.status, 403);
  assert.ok((await initial.text()).includes(retry));
  const start = async path => {
    const response = await call(path);
    const authorize = new URL(response.headers.get("location"));
    return { state: authorize.searchParams.get("state"), cookie: response.headers.getSetCookie()[0].split(";")[0], authorize };
  };
  const flow = await start(retry);
  assert.equal(flow.authorize.searchParams.get("max_age"), "0");
  assert.equal(flow.authorize.searchParams.get("prompt"), "login");
  const other = await start("/login");
  assert.notEqual(flow.cookie.split("=")[0], other.cookie.split("=")[0]);
  const complete = (attempt, cookie) => call("/callback?code=verified&state=" + attempt.state, "GET", undefined, { cookie });
  const verifiedIdentity = { iss: env.issuer, sub: "oidc|identity-admin", email: "identity-admin@onesa.test", email_verified: true };
  setRedeem(async () => verifiedIdentity);
  const missing = await complete(flow, [session.cookie, flow.cookie, other.cookie].join("; "));
  assert.equal(missing.status, 403);
  assert.equal(missing.headers.getSetCookie().length, 0);
  const message = await missing.text();
  assert.match(message, /Second factor not verified/);
  assert.ok(message.includes(retry));
  assert.equal((await complete(other, other.cookie)).status, 303);
  assert.equal((await complete(flow, flow.cookie)).status, 400);
  const fresh = await start(retry);
  setRedeem(async () => ({ ...verifiedIdentity, "https://onesa.eu/claims/mfa_time": Math.floor(Date.now() / 1000) }));
  const completed = await complete(fresh, fresh.cookie);
  assert.equal(completed.headers.get("location"), "/admin?product=pasofi");
  const verifiedSession = completed.headers.getSetCookie()[0].split(";")[0];
  assert.equal((await call(completed.headers.get("location"), "GET", undefined, { cookie: verifiedSession })).status, 200);
});

test("active Onesa administrators can enroll and verify a local authenticator after fresh provider sign-in", async t => {
  const audience = "https://api.pasofi.onesa.test";
  const resources = new Map(env.resources);
  resources.set(audience, {product:"pasofi",clients:["pasofi-web"]});
  const { call, login, setRedeem, store, admin } = await fixture(t, { authenticatorKey: Buffer.alloc(32, 5), resources });
  const original = await login("identity-admin", "/admin", Date.now() - 600000);
  const scope = "/admin?product=pasofi";
  const path = "/account/authenticator";
  const stepUp = "/step-up?return=" + encodeURIComponent(scope);
  async function start(accountCookie, subject = "oidc|identity-admin") {
    const response = await call(stepUp, "GET", undefined, { cookie: accountCookie });
    if (response.headers.get("location") === path) return response;
    const param = new URL(response.headers.get("location")).searchParams;
    assert.equal(param.get("prompt"), "none");
    assert.equal(param.get("max_age"), "1800");
    const attempt = response.headers.getSetCookie()[0].split(";")[0];
    setRedeem(async () => ({ iss: env.issuer, sub: subject, email: "identity-admin@onesa.test", email_verified: true }));
    return call("/callback?code=controlled&state=" + param.get("state"), "GET", undefined, {
      cookie: accountCookie + "; " + attempt,
    });
  }
  const mismatch = await start(original.cookie, "oidc|different");
  assert.equal(mismatch.status, 403);
  const expiredProvider = await call(stepUp, "GET", undefined, { cookie: original.cookie });
  const oauthState = new URL(expiredProvider.headers.get("location")).searchParams.get("state");
  const retryCookie = expiredProvider.headers.getSetCookie()[0].split(";")[0];
  const fallback = await call("/callback?error=login_required&state=" + oauthState, "GET", undefined, {
    cookie: original.cookie + "; " + retryCookie,
  });
  assert.equal(fallback.status, 401);
  assert.match(await fallback.text(), /confirm_sign_in=1/);
  const interactive = await call(stepUp + "&confirm_sign_in=1", "GET", undefined, { cookie: original.cookie });
  assert.equal(new URL(interactive.headers.get("location")).searchParams.get("prompt"), "login");
  const started = await start(original.cookie);
  assert.equal(started.headers.get("location"), path);
  const factor = started.headers.getSetCookie()[0].split(";")[0];
  const headers = { cookie: original.cookie + "; " + factor, origin: env.origin };
  assert.equal((await call(path, "GET", undefined, { cookie: factor })).status, 403);
  const setup = await call(path, "GET", undefined, headers);
  assert.equal(setup.status, 200);
  assert.equal(setup.headers.get("cache-control"), "no-store, no-transform");
  assert.equal(setup.headers.get("referrer-policy"), "same-origin");
  assert.match(setup.headers.get("content-security-policy"), /img-src [^;]* data:/);
  const html = await setup.text();
  assert.match(html, /src="data:image\/gif;base64,[A-Za-z0-9+/]+=*" alt="QR code for adding Onesa to an authenticator app"/);
  const setupKey = html.match(/aria-label="Authenticator setup key">([A-Z2-7 ]+)</)[1].replaceAll(" ", "");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = Array.from(setupKey, letter => alphabet.indexOf(letter).toString(2).padStart(5, "0")).join("");
  const raw = Buffer.from(bits.match(/[01]{8}/g).map(value => parseInt(value, 2)));
  const csrf = html.match(/name="csrf" value="([^"]+)"/)[1];
  const code = authenticatorCode(raw, Math.floor(Date.now() / 30000));
  const form = new URLSearchParams({ csrf, code }).toString();
  assert.equal((await call(path, "POST", form, { ...headers, origin: "https://untrusted.test" })).status, 403);
  assert.equal((await call(path, "POST", form, { ...headers, origin: "null" })).status, 403);
  const valid = await call(path, "POST", form, headers);
  assert.equal(valid.headers.get("location"), scope);
  assert.ok(valid.headers.getSetCookie().some(value => value.startsWith("__Host-onesa-authenticator=;")));
  const nextCookie = valid.headers.getSetCookie()[0].split(";")[0];
  assert.equal((await call(scope, "GET", undefined, { cookie: nextCookie })).status, 200);
  assert.equal((await call(path, "POST", form, headers)).status, 403);
  const stored = store.one("SELECT ciphertext,last_counter FROM account_authenticators WHERE id=?", admin.id);
  assert.ok(stored.ciphertext && !stored.ciphertext.includes(setupKey) && !stored.ciphertext.includes(raw.toString("base64url")));
  const later = await start(nextCookie);
  assert.equal(later.headers.get("location"),path);
  const laterCookie = later.headers.getSetCookie()[0].split(";")[0];
  const laterHeaders = { cookie: nextCookie + "; " + laterCookie, origin: env.origin };
  const challenge = await (await call(path, "GET", undefined, laterHeaders)).text();
  assert.match(challenge, /Enter your authenticator code/);
  assert.doesNotMatch(challenge, /Authenticator setup key/);
  assert.doesNotMatch(challenge, /authenticator setup QR code/);
  const nextCsrf = challenge.match(/name="csrf" value="([^"]+)"/)[1];
  const previousCode = authenticatorCode(raw, stored.last_counter);
  assert.equal((await call(path, "POST", new URLSearchParams({ csrf: nextCsrf, code: previousCode }).toString(), laterHeaders)).status, 400);
  const staffPath = "/account/pasofi-authenticator";
  const address = "/internal/pasofi-authenticator/";
  const detail = {subject:"oidc|identity-admin",clientId:"pasofi-web",audience};
  const policyHeaders = {authorization:"Bearer " + env.policyKey};
  const exchange = (phase, body, headers = policyHeaders) => call(address + phase, "POST", JSON.stringify(body), headers);
  assert.equal((await exchange("start",detail,{})).status,401);
  assert.equal((await exchange("start",{...detail,clientId:"other-product"})).status,403);
  const ticket = (await (await exchange("start",detail)).json()).ticket;
  const state = "provider-state-abcdef-012345";
  const entry = staffPath + "?ticket=" + ticket + "&state=" + state;
  const bound = await call(entry);
  assert.equal(bound.headers.get("location"),staffPath);
  assert.equal(bound.headers.get("referrer-policy"),"no-referrer");
  assert.equal((await call(entry)).status,400);
  const staffCookie = bound.headers.getSetCookie()[0].split(";")[0];
  const staffHeaders = {cookie:staffCookie,origin:env.origin};
  const staffResponse = await call(staffPath,"GET",undefined,staffHeaders);
  assert.equal(staffResponse.headers.get("referrer-policy"),"same-origin");
  const staffPage = await staffResponse.text();
  assert.match(staffPage,/Verify PasoFi staff sign-in/);
  assert.doesNotMatch(staffPage,/Authenticator setup key/);
  const staffCsrf = staffPage.match(/name="csrf" value="([^"]+)"/)[1];
  const next = authenticatorCode(raw,stored.last_counter+1);
  const verified = await call(staffPath,"POST",new URLSearchParams({csrf:staffCsrf,code:next}).toString(),staffHeaders);
  assert.equal(verified.status,200);
  assert.equal(verified.headers.get("referrer-policy"),"no-referrer");
  const result = await verified.text();
  assert.ok(result.includes('action="' + new URL("/continue?state="+state,env.issuer).href + '"'));
  const receipt = result.match(/name="onesa_factor_receipt" value="([^"]+)"/)[1];
  assert.equal((await exchange("finish",{...detail,receipt,state:"wrong-provider-state"})).status,403);
  assert.equal((await exchange("finish",{...detail,receipt,state})).status,200);
  assert.equal((await exchange("finish",{...detail,receipt,state})).status,403);
});

test("PasoFi staff can enroll during app sign-in and return without a browser receipt", async t => {
  const audience = "https://api.pasofi.onesa.test";
  const resources = new Map([[audience, { product: "pasofi", clients: ["pasofi-web"] }]]);
  const { call, store, admin } = await fixture(t, { authenticatorKey: Buffer.alloc(32, 8), resources });
  const actor = store.register(env.issuer, "oidc|staff-enrollment", "staff-enrollment@example.test");
  store.change(admin.id, actor.id, actor.revision, { kind: "status", status: "active" });
  const step = "/account/pasofi-authenticator";
  const body = { subject: "oidc|staff-enrollment", clientId: "pasofi-web", audience, continuation: "state" };
  const service = (phase, values) => call("/internal/pasofi-authenticator/" + phase, "POST",
    JSON.stringify({ ...body, ...values }), { authorization: "Bearer " + env.policyKey });
  const state = "state-from-the-original-auth0-transaction";
  const { ticket } = (await (await service("start", { allowEnrollment: true })).json());
  const begun = await call(step + "?ticket=" + ticket + "&state=" + state);
  const cookies = { cookie: begun.headers.getSetCookie()[0].split(";")[0], origin: env.origin };
  const duplicate = (await (await service("start", { allowEnrollment: true })).json()).ticket;
  assert.equal((await call(step + "?ticket=" + duplicate + "&state=" + state)).status, 400);
  const before = await call(step, "GET", undefined, cookies);
  assert.equal(before.status, 200);
  const html = await before.text();
  assert.match(html, /Set up your PasoFi authenticator/);
  assert.match(html, /data:image\/gif/);
  const setupKey = html.match(/aria-label="Authenticator setup key">([A-Z2-7 ]+)</)[1].replaceAll(" ", "");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = Array.from(setupKey, char => alphabet.indexOf(char).toString(2).padStart(5, "0")).join("");
  const code = authenticatorCode(Buffer.from(bits.match(/[01]{8}/g).map(value => parseInt(value, 2))), Math.floor(Date.now() / 30000));
  const csrf = html.match(/name="csrf" value="([^"]+)"/)[1];
  const form = new URLSearchParams({ csrf, code }).toString();
  assert.equal((await service("finish", { state })).status, 403);
  assert.equal((await call(step, "POST", form, { ...cookies, origin: "null" })).status, 403);
  const verified = await call(step, "POST", form, cookies);
  assert.equal(verified.status, 200);
  assert.equal(verified.headers.has("location"), false);
  assert.equal(verified.headers.get("referrer-policy"), "no-referrer");
  assert.match(verified.headers.getSetCookie()[0], /Max-Age=0/);
  const returnPage = await verified.text();
  const continuation = new URL("/continue?state=" + state, env.issuer).href;
  assert.ok(returnPage.includes('<meta http-equiv="refresh" content="0;url=' + continuation + '">'));
  assert.ok(returnPage.includes('rel="noreferrer" href="' + continuation + '">Continue to PasoFi</a>'));
  // The single-use continue link stays hidden while the automatic return loads.
  assert.match(returnPage, /<div class="fallback">[^]*?Continue to PasoFi<\/a><\/div>/);
  assert.match(returnPage, /\.fallback \{ visibility: hidden; animation: reveal-fallback 0s 10s forwards; \}/);
  assert.equal(returnPage.match(/\/continue\?state=/g).length, 2);
  assert.doesNotMatch(returnPage, /onesa_(factor|browser)_receipt/);
  assert.equal((await service("finish", { state: state + "-wrong" })).status, 403);
  assert.equal((await service("finish", { state, receipt: "R".repeat(43) })).status, 403);
  assert.equal((await service("finish", { state })).status, 200);
  assert.equal((await service("finish", { state })).status, 403);
  assert.ok(store.one("SELECT 1 FROM account_authenticators WHERE id=?", actor.id));
});

test("product administrators verify with Identity's authenticator; other roles cannot start it", async t => {
  const audience = "https://api.drone.onesa.test";
  const resources = new Map([[audience, { product: "drone", clients: ["drone-web"] }]]);
  const { call, store, admin } = await fixture(t, { authenticatorKey: Buffer.alloc(32, 9), resources });
  const actor = store.register(env.issuer, "oidc|drone-admin", "drone-admin@example.test");
  store.change(admin.id, actor.id, actor.revision, { kind: "status", status: "active" });
  store.change(admin.id, actor.id, actor.revision + 1, { kind: "grant", product: "drone", role: "operator", status: "active" });
  const step = "/account/pasofi-authenticator";
  const body = { subject: "oidc|drone-admin", clientId: "drone-web", audience, continuation: "state" };
  const service = (phase, values) => call("/internal/pasofi-authenticator/" + phase, "POST",
    JSON.stringify({ ...body, ...values }), { authorization: "Bearer " + env.policyKey });
  assert.equal((await service("start", { allowEnrollment: true })).status, 403);
  const current = store.one("SELECT revision FROM accounts WHERE id=?", actor.id).revision;
  store.change(admin.id, actor.id, current, { kind: "grant", product: "drone", role: "administrator", status: "active" });
  assert.equal((await service("start", { allowEnrollment: true, clientId: "other-web" })).status, 403);

  // Without a fresh password the first authenticator is added in account security.
  const late = (await (await service("start", { allowEnrollment: false })).json()).ticket;
  const lateBound = await call(step + "?ticket=" + late + "&state=" + "late-state-from-auth0-0001");
  const lateCookies = { cookie: lateBound.headers.getSetCookie()[0].split(";")[0], origin: env.origin };
  const lateAnswer = await call(step, "GET", undefined, lateCookies);
  assert.equal(lateAnswer.status, 403);
  const latePage = await lateAnswer.text();
  assert.match(latePage, /Set up your authenticator first/);
  assert.match(latePage, /Signing in to Onesa Drone needs an authenticator app/);
  assert.ok(latePage.includes('href="/login?return=%2Faccount%23account-security"'));

  const state = "drone-state-from-the-original-auth0-transaction";
  const { ticket } = await (await service("start", { allowEnrollment: true })).json();
  const begun = await call(step + "?ticket=" + ticket + "&state=" + state);
  const cookies = { cookie: begun.headers.getSetCookie()[0].split(";")[0], origin: env.origin };
  const html = await (await call(step, "GET", undefined, cookies)).text();
  assert.match(html, /<title>Set up your authenticator for Onesa Drone · Onesa Account<\/title>/);
  assert.match(html, /<button class="primary">Verify and continue<\/button>/);
  assert.doesNotMatch(html, /PasoFi/);
  const setupKey = html.match(/aria-label="Authenticator setup key">([A-Z2-7 ]+)</)[1].replaceAll(" ", "");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = Array.from(setupKey, char => alphabet.indexOf(char).toString(2).padStart(5, "0")).join("");
  const raw = Buffer.from(bits.match(/[01]{8}/g).map(value => parseInt(value, 2)));
  const csrf = html.match(/name="csrf" value="([^"]+)"/)[1];
  const verified = await call(step, "POST", new URLSearchParams({ csrf, code: authenticatorCode(raw, Math.floor(Date.now() / 30000)) }).toString(), cookies);
  assert.equal(verified.status, 200);
  const returnPage = await verified.text();
  assert.match(returnPage, /Continue to Onesa Drone<\/a>/);
  const finished = await service("finish", { state, session: "auth0-session-drone-browser" });
  assert.equal(finished.status, 200);
  assert.ok(Number.isSafeInteger((await finished.json()).mfaTime));
  // Only internal staff tools remember a code; Drone checks proof under five minutes.
  assert.equal(store.one("SELECT count(*) AS n FROM staff_factor_sessions").n, 0);
  assert.equal((await service("finish", { state })).status, 403);
  assert.ok(store.one("SELECT 1 FROM account_authenticators WHERE id=?", actor.id));
  assert.ok(store.all("SELECT detail FROM audit WHERE action='authenticator-enrolled' AND target=?", actor.id)
    .some(row => JSON.parse(row.detail).product === "drone"));

  // A revoked role cannot start or finish the authenticator step.
  const second = "drone-state-before-the-role-was-revoked";
  const pending = (await (await service("start", {})).json()).ticket;
  await call(step + "?ticket=" + pending + "&state=" + second);
  const revision = store.one("SELECT revision FROM accounts WHERE id=?", actor.id).revision;
  store.change(admin.id, actor.id, revision, { kind: "grant", product: "drone", role: "administrator", status: "revoked" });
  assert.equal((await service("start", {})).status, 403);
  assert.equal((await service("finish", { state: second })).status, 403);
});

test("an internal staff tool's code lasts its own Auth0 session for eight hours, never another product or browser", async t => {
  const docs = "https://api.docs.onesa.test", drone = "https://api.drone.onesa.test";
  const resources = new Map([
    [docs, { product: "internal-documents", clients: ["intranet-web"] }],
    [drone, { product: "drone", clients: ["drone-web"] }],
  ]);
  const { call, store, admin } = await fixture(t, { authenticatorKey: Buffer.alloc(32, 7), resources });
  const actor = store.register(env.issuer, "oidc|docs-editor", "docs-editor@example.test");
  store.change(admin.id, actor.id, actor.revision, { kind: "status", status: "active" });
  store.change(admin.id, actor.id, actor.revision + 1, { kind: "grant", product: "internal-documents", role: "editor", status: "active" });
  store.change(admin.id, actor.id, actor.revision + 2, { kind: "grant", product: "drone", role: "administrator", status: "active" });
  const key = { authorization: "Bearer " + env.policyKey };
  const decide = async (audience, client, session) => {
    const response = await call("/internal/decision", "POST",
      JSON.stringify({ subject: "oidc|docs-editor", audience, client, session }), key);
    assert.equal(response.status, 200);
    return response.json();
  };
  const browser = "auth0-session-of-the-editors-laptop";
  const before = await decide(docs, "intranet-web", browser);
  assert.equal(before.require_mfa, true);
  assert.equal(before.factor_time, undefined);

  // The editor enters a code once, in this browser session.
  const step = "/account/pasofi-authenticator", state = "docs-state-from-the-original-auth0-transaction";
  const service = (phase, values) => call("/internal/pasofi-authenticator/" + phase, "POST",
    JSON.stringify({ subject: "oidc|docs-editor", clientId: "intranet-web", audience: docs, continuation: "state", ...values }), key);
  const { ticket } = await (await service("start", { allowEnrollment: true })).json();
  const begun = await call(step + "?ticket=" + ticket + "&state=" + state);
  const cookies = { cookie: begun.headers.getSetCookie()[0].split(";")[0], origin: env.origin };
  const html = await (await call(step, "GET", undefined, cookies)).text();
  const setupKey = html.match(/aria-label="Authenticator setup key">([A-Z2-7 ]+)</)[1].replaceAll(" ", "");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = Array.from(setupKey, char => alphabet.indexOf(char).toString(2).padStart(5, "0")).join("");
  const raw = Buffer.from(bits.match(/[01]{8}/g).map(value => parseInt(value, 2)));
  const csrf = html.match(/name="csrf" value="([^"]+)"/)[1];
  const code = authenticatorCode(raw, Math.floor(Date.now() / 30000));
  assert.equal((await call(step, "POST", new URLSearchParams({ csrf, code }).toString(), cookies)).status, 200);
  const finished = await service("finish", { state, session: browser });
  assert.equal(finished.status, 200);
  const { mfaTime } = await finished.json();
  const row = store.one("SELECT session_hash,verified_at FROM staff_factor_sessions WHERE id=?", actor.id);
  assert.ok(row && !row.session_hash.includes(browser), "only a hash of the session id is stored");

  // Later sign-ins in the same session reuse the real verification time.
  assert.equal((await decide(docs, "intranet-web", browser)).factor_time, mfaTime);
  // Another browser (or a password alone on another device) has another session.
  assert.equal((await decide(docs, "intranet-web", "auth0-session-of-someone-elses-phone")).factor_time, undefined);
  assert.equal((await decide(docs, "intranet-web", undefined)).factor_time, undefined);
  // Other products keep their own fresh proof, even in the same session.
  const droneDecision = await decide(drone, "drone-web", browser);
  assert.equal(droneDecision.require_mfa, true);
  assert.equal(droneDecision.factor_time, undefined);
  // After eight hours the code no longer counts.
  store.run("UPDATE staff_factor_sessions SET verified_at=? WHERE id=?", Date.now() - 8 * 3600 * 1000 - 1000, actor.id);
  assert.equal((await decide(docs, "intranet-web", browser)).factor_time, undefined);
  // A suspended account gets no decision at all.
  store.run("UPDATE staff_factor_sessions SET verified_at=? WHERE id=?", Date.now() - 60000, actor.id);
  const revision = store.one("SELECT revision FROM accounts WHERE id=?", actor.id).revision;
  store.change(admin.id, actor.id, revision, { kind: "status", status: "suspended" });
  assert.equal((await call("/internal/decision", "POST",
    JSON.stringify({ subject: "oidc|docs-editor", audience: docs, client: "intranet-web", session: browser }), key)).status, 403);
});

test("a product that opts in keeps an administrator's code through refresh for eight hours, in that session only", async t => {
  const drone = "https://api.drone.onesa.test", robot = "https://api.robot.onesa.test";
  const resources = new Map([
    [drone, { product: "drone", clients: ["drone-web"], factorSession: true }],
    [robot, { product: "robot", clients: ["robot-web"] }],
  ]);
  const { call, store, admin } = await fixture(t, { authenticatorKey: Buffer.alloc(32, 7), resources });
  const actor = store.register(env.issuer, "oidc|drone-admin", "drone-admin@example.test");
  store.change(admin.id, actor.id, actor.revision, { kind: "status", status: "active" });
  store.change(admin.id, actor.id, actor.revision + 1, { kind: "grant", product: "drone", role: "administrator", status: "active" });
  store.change(admin.id, actor.id, actor.revision + 2, { kind: "grant", product: "robot", role: "administrator", status: "active" });
  const key = { authorization: "Bearer " + env.policyKey };
  // A refresh sends the subject, audience, client and session, and no redirect URI.
  const decide = async (audience, client, session) => {
    const response = await call("/internal/decision", "POST",
      JSON.stringify({ subject: "oidc|drone-admin", audience, client, session }), key);
    assert.equal(response.status, 200);
    return response.json();
  };
  const browser = "auth0-session-of-the-drone-admins-laptop";
  const enterCode = async (audience, client, state, session) => {
    const step = "/account/pasofi-authenticator";
    const service = (phase, values) => call("/internal/pasofi-authenticator/" + phase, "POST",
      JSON.stringify({ subject: "oidc|drone-admin", clientId: client, audience, continuation: "state", ...values }), key);
    const { ticket } = await (await service("start", { allowEnrollment: true })).json();
    const begun = await call(step + "?ticket=" + ticket + "&state=" + state);
    const cookies = { cookie: begun.headers.getSetCookie()[0].split(";")[0], origin: env.origin };
    const html = await (await call(step, "GET", undefined, cookies)).text();
    const csrf = html.match(/name="csrf" value="([^"]+)"/)[1];
    const setupKey = html.match(/aria-label="Authenticator setup key">([A-Z2-7 ]+)</)?.[1].replaceAll(" ", "");
    if (setupKey) {
      const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
      const bits = Array.from(setupKey, char => alphabet.indexOf(char).toString(2).padStart(5, "0")).join("");
      enterCode.raw = Buffer.from(bits.match(/[01]{8}/g).map(value => parseInt(value, 2)));
    }
    enterCode.step = (enterCode.step ?? Math.floor(Date.now() / 30000)) + 1;
    const code = authenticatorCode(enterCode.raw, enterCode.step - 1);
    assert.equal((await call(step, "POST", new URLSearchParams({ csrf, code }).toString(), cookies)).status, 200);
    const finished = await service("finish", { state, session });
    assert.equal(finished.status, 200);
    return (await finished.json()).mfaTime;
  };
  assert.equal((await decide(drone, "drone-web", browser)).factor_time, undefined);
  const mfaTime = await enterCode(drone, "drone-web", "drone-state-from-the-original-auth0-transaction", browser);

  // Every refresh in that session keeps the real code time, and says so.
  const kept = await decide(drone, "drone-web", browser);
  assert.equal(kept.require_mfa, true);
  assert.equal(kept.factor_time, mfaTime);
  assert.equal(kept.factor_session, true);
  assert.deepEqual(kept.roles, ["administrator"]);
  // Another session, or none, has nothing to keep.
  for (const other of ["auth0-session-of-a-stolen-phone", undefined])
    assert.equal((await decide(drone, "drone-web", other)).factor_time, undefined);
  // A product that has not opted in keeps asking at each sign-in, even in the same session.
  const strict = await decide(robot, "robot-web", browser);
  assert.equal(strict.factor_time, undefined);
  assert.equal(strict.factor_session, undefined);
  assert.equal(store.one("SELECT count(*) AS n FROM staff_factor_sessions").n, 1);
  // A code entered for that product is not remembered either.
  await enterCode(robot, "robot-web", "robot-state-from-the-original-auth0-transaction", "auth0-session-of-the-robot-tab");
  assert.equal(store.one("SELECT count(*) AS n FROM staff_factor_sessions").n, 1);

  // After eight hours the code no longer counts.
  store.run("UPDATE staff_factor_sessions SET verified_at=? WHERE id=?", Date.now() - 8 * 3600 * 1000 - 1000, actor.id);
  assert.equal((await decide(drone, "drone-web", browser)).factor_time, undefined);
  // An authenticator reset ends every remembered code at once.
  store.run("UPDATE staff_factor_sessions SET verified_at=? WHERE id=?", Date.now() - 60000, actor.id);
  assert.ok((await decide(drone, "drone-web", browser)).factor_time);
  store.resetAuthenticator(admin.id, actor.id, store.one("SELECT revision FROM accounts WHERE id=?", actor.id).revision);
  assert.equal(store.one("SELECT count(*) AS n FROM staff_factor_sessions WHERE id=?", actor.id).n, 0);
  assert.equal((await decide(drone, "drone-web", browser)).factor_time, undefined);
  // A removed role gets no decision at all.
  store.change(admin.id, actor.id, store.one("SELECT revision FROM accounts WHERE id=?", actor.id).revision,
    { kind: "grant", product: "drone", role: "administrator", status: "revoked" });
  assert.equal((await call("/internal/decision", "POST",
    JSON.stringify({ subject: "oidc|drone-admin", audience: drone, client: "drone-web", session: browser }), key)).status, 403);
});

test("Portal administrator has no Identity access; stale MFA and forged form denied", async (t) => {
  const { store, call, login } = await fixture(t),
    a = store.register(env.issuer, "oidc|portal", "portal@onesa.test");
  store.change("test", a.id, 1, { kind: "status", status: "active" });
  store.change("test", a.id, 2, {
    kind: "grant",
    product: "portal",
    role: "administrator",
    status: "active",
  });
  const p = await login("portal");
  assert.equal(
    (await call("/admin", "GET", undefined, { cookie: p.cookie })).status,
    403,
  );
  assert.equal(store.activeGrant(a.id, "engineering-documents"), undefined);
  const stale = await login("identity-admin", "/admin", Date.now() - 600000);
  assert.match(
    await (
      await call("/admin", "GET", undefined, { cookie: stale.cookie })
    ).text(),
    /Verify your identity/,
  );
  const aSession = await login("identity-admin");
  assert.equal(
    (
      await call("/admin/invite", "POST", "email=other%40onesa.test", {
        cookie: aSession.cookie,
        origin: "https://other.test",
      })
    ).status,
    403,
  );
});
test("Identity administration rejects an active grant with any role other than admin", async (t) => {
  const { store, call } = await fixture(t);
  const user = store.register(env.issuer, "fixture|malformed-identity-role", "malformed-role@onesa.test");
  store.change("test", user.id, 1, { kind: "status", status: "active" });
  // The SQLite table intentionally cannot encode the JavaScript product-role
  // catalog as a CHECK constraint. Simulate a corrupted or legacy row at the
  // authorization boundary and prove it cannot confer administrator access.
  store.run(
    "INSERT INTO grants VALUES(?,?,?,?)",
    user.id,
    "identity",
    "viewer",
    "active",
  );
  const token = "malformed-identity-role-session";
  store.run(
    "INSERT INTO sessions VALUES(?,?,?,?,?)",
    digest(token),
    user.id,
    "csrf",
    Date.now() + 1800000,
    Date.now(),
  );
  const response = await call("/admin", "GET", undefined, {
    cookie: "__Host-onesa-session=" + token,
  });
  assert.equal(response.status, 403);
  assert.match(await response.text(), /Identity administrator required/);
});

test("administrators cannot invite an address already owned by a pending or suspended account", async (t) => {
  const { store, call, login } = await fixture(t);
  const pending = store.register(env.issuer, "fixture|pending-existing", "pending-existing@onesa.test");
  const suspended = store.register(env.issuer, "fixture|suspended-existing", "suspended-existing@onesa.test");
  store.change("test", suspended.id, 1, { kind: "status", status: "suspended" });
  const admin = await login("identity-admin");
  const adminPage = await call("/admin", "GET", undefined, { cookie: admin.cookie });
  const csrf = (await adminPage.text()).match(/name="csrf" value="([^"]+)"/)[1];

  for (const email of ["PENDING-EXISTING@onesa.test", "SUSPENDED-EXISTING@onesa.test"]) {
    const response = await call(
      "/admin/invite",
      "POST",
      new URLSearchParams({ csrf, email }),
      { cookie: admin.cookie, origin: env.origin },
    );
    assert.equal(response.status, 409);
    assert.match(await response.text(), /An account already exists for this address/);
  }
  assert.equal(store.one("SELECT count(*) AS n FROM invites").n, 0);
  assert.equal(store.one("SELECT count(*) AS n FROM audit WHERE action='invite'").n, 0);
  assert.equal(store.lookup(env.issuer, "fixture|pending-existing").id, pending.id);
  assert.equal(store.lookup(env.issuer, "fixture|suspended-existing").status, "suspended");
});

test("Identity administrator bootstrap requires the configured issuer and ignores stale suspended-admin grants", () => {
  const store = openStore(":memory:");
  try {
    const foreign = store.register(
      "https://attacker.example/",
      "attacker|admin",
      "foreign@onesa.test",
    );
    assert.throws(
      () => bootstrapIdentityAdmin(store, env.issuer, foreign.id, "owner-approval"),
      /configured issuer/,
    );

    const previous = store.register(env.issuer, "auth0|previous-admin", "previous@onesa.test");
    store.change("test", previous.id, 1, { kind: "status", status: "active" });
    store.change("test", previous.id, 2, {
      kind: "grant", product: "identity", role: "administrator", status: "active",
    });
    store.change("test", previous.id, 3, { kind: "status", status: "suspended" });

    const malformed = store.register(env.issuer, "auth0|malformed-role", "malformed-role@onesa.test");
    store.change("test", malformed.id, 1, { kind: "status", status: "active" });
    // A non-admin Identity grant must not block recovery bootstrap.
    store.run("INSERT INTO grants VALUES(?,?,?,?)", malformed.id, "identity", "viewer", "active");

    const replacement = store.register(env.issuer, "auth0|replacement-admin", "replacement@onesa.test");
    bootstrapIdentityAdmin(store, env.issuer, replacement.id, "independent-owner-approval");
    assert.equal(store.lookup(env.issuer, "auth0|replacement-admin").status, "active");
    assert.equal(store.activeGrant(replacement.id, "identity").role, "administrator");
    assert.equal(store.activeGrant(previous.id, "identity"), undefined);
    assert.throws(
      () => bootstrapIdentityAdmin(store, env.issuer, foreign.id, "second-approval"),
      /active Identity administrator already exists/,
    );
  } finally {
    store.db.close();
  }
});

test("link-proof CLI creates a private SQLite database when run on a protected host", () => {
  const directory = mkdtempSync(join(tmpdir(), "onesa-identity-link-proof-"));
  try {
    const database = join(directory, "identity.sqlite");
    const manifest = join(directory, "proofs.json");
    writeFileSync(manifest, "[]", { mode: 0o600 });
    const script = fileURLToPath(new URL("../migration/link-proof.js", import.meta.url));
    const result = spawnSync(process.execPath, [script, database, env.issuer, manifest], {
      encoding: "utf8",
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(statSync(database).mode & 0o777, 0o600);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("provider subject proof and one-use invitations preserve account separation", async (t) => {
  const { store } = await fixture(t),
    token = store.invite("test", "new@onesa.test");
  assert.throws(() =>
    store.register(env.issuer, "other", "unknown@onesa.test", token),
  );
  const a = store.register(env.issuer, "new", "new@onesa.test", token);
  assert.equal(a.status, "pending");
  assert.equal(
    store.one("SELECT 1 FROM invites WHERE hash=?", digest(token)),
    undefined,
  );
  assert.throws(
    () => store.register(env.issuer, "different", "NEW@onesa.test"),
    /ownership/,
  );
  assert.equal(store.lookup(env.issuer, "different"), undefined);
});
test("state is single-use and cross-origin return request resolves to account", async (t) => {
  const { call, login } = await fixture(t);
  const r = await login("someone", "https://outside.test/");
  assert.equal(r.url, "/account");
  const response = await call("/callback?code=random&state=absent");
  assert.equal(response.status, 400);
});
test("schema-based import is idempotent; stale snapshot cannot erase post-cutover changes; rollback keeps new memberships and suspensions", () => {
  const x = openStore(":memory:"),
    y = openStore(":memory:");
  try {
    const owner = randomUUID(),
      second = randomUUID(),
      membership_id = randomUUID();
    const snapshot = {
      version: 1,
      accounts: [
        {
          id: owner,
          email: "owner@onesa.test",
          status: "active",
          role: "owner",
        },
        {
          id: second,
          email: "second@onesa.test",
          status: "active",
          role: "member",
        },
      ],
      grants: [
        { id: second, product: "farmer", role: "user", status: "active" },
        { id: owner, product: "pasofi", role: "administrator", status: "active" },
      ],
      docs: [{ id: second, membership_id, enabled: true }],
      drone_memberships: [],
      registrations: [],
    };
    const proofs = [
      {
        id: second,
        issuer: env.issuer,
        subject: "provider|second",
        method: "dual-authentication",
        receipt: "verified-receipt-1",
      },
    ];
    for (const s of [x, y]) {
      const r = applySnapshot(s, "pilot", snapshot, proofs, env.issuer);
      assert.equal(r.accounts, 2);
      assert.equal(s.activeGrant(owner, "identity"), undefined);
      assert.equal(s.activeGrant(owner, "pasofi"), undefined);
      assert.equal(s.activeGrant(second, "internal-documents"), undefined);
      assert.equal(s.activeGrant(second, "engineering-documents").role, "viewer");
      assert.equal(
        s.one("SELECT count(*) AS n FROM legacy_inventory WHERE kind='docs'").n,
        1,
      );
      assert.ok(r.pending.some((x) => x.kind === "review-product-grant"));
      assert.ok(r.pending.some((x) => x.kind === "provider-ownership-proof"));
    }
    x.change("test", second, 1, { kind: "status", status: "suspended" });
    const newUser = x.register(env.issuer, "provider|new", "new@onesa.test");
    x.change("test", newUser.id, 1, { kind: "status", status: "active" });
    x.change("test", newUser.id, 2, {
      kind: "grant",
      product: "farmer",
      role: "user",
      status: "active",
    });
    assert.equal(
      applySnapshot(x, "pilot", snapshot, proofs, env.issuer).replay,
      true,
    );
    assert.equal(x.activeGrant(second, "farmer"), undefined);
    assert.throws(
      () => applySnapshot(x, "pilot", snapshot, [], env.issuer),
      /reused/,
    );
    applyProofs(x, env.issuer, [{
      id: owner, issuer: env.issuer, subject: "provider|owner",
      method: "dual-authentication", receipt: "verified-after-cutover",
    }]);
    x.requestRegistration(newUser.id, "admin");
    const delta = rollbackDelta(x, "pilot");
    replayDelta(y, delta);
    assert.deepEqual([...registrations(y.db, newUser.id)], [["admin", "pending"]]);
    assert.equal(registrations(y.db, owner).size, 0);
    assert.equal(y.activeGrant(second, "farmer"), undefined);
    assert.equal(y.activeGrant(newUser.id, "farmer").role, "user");
    assert.equal(y.lookup(env.issuer, "provider|new").id, newUser.id);
    const pending = (store) => applySnapshot(store, "pilot", snapshot, proofs, env.issuer).pending;
    assert.deepEqual(pending(y), pending(x));
    // A target replayed with the earlier release may still have the old proof reminder.
    y.run("INSERT INTO migration_discrepancies VALUES('provider-ownership-proof',?)", owner);
    assert.equal(replayDelta(y, delta).replay, true);
    assert.deepEqual(pending(y), pending(x));
    assert.ok(pending(y).some(row => row.kind === "review-product-grant"));
  } finally {
    x.db.close();
    y.db.close();
  }
});
test("legacy import preserves explicit Portal and Engineering grant decisions over inferred memberships", () => {
  const store = openStore(":memory:");
  try {
    const portalUser = randomUUID(),
      docsUser = randomUUID(),
      identityAdmin = randomUUID(),
      globalAdmin = randomUUID(),
      explicitAdmin = randomUUID();
    const snapshot = {
      version: 1,
      accounts: [
        { id: portalUser, email: "portal@onesa.test", status: "active", role: "owner" },
        { id: docsUser, email: "docs@onesa.test", status: "active", role: "member" },
        { id: identityAdmin, email: "identity-admin@onesa.test", status: "active", role: "member" },
        { id: globalAdmin, email: "global-admin@onesa.test", status: "active", role: "administrator" },
        { id: explicitAdmin, email: "explicit-admin@onesa.test", status: "active", role: "member" },
      ],
      grants: [
        { id: portalUser, product: "portal", role: "editor", status: "active" },
        { id: docsUser, product: "engineering-documents", role: "viewer", status: "revoked" },
        { id: identityAdmin, product: "identity", role: "administrator", status: "active" },
        { id: explicitAdmin, product: "portal", role: "administrator", status: "active" },
      ],
      docs: [
        { id: docsUser, membership_id: randomUUID(), enabled: true },
      ],
      registrations: [],
      drone_memberships: [],
    };
    applySnapshot(store, "explicit-grants", snapshot, [], env.issuer);
    assert.equal(store.activeGrant(portalUser, "portal").role, "editor");
    assert.equal(
      store.one("SELECT role,status FROM grants WHERE id=? AND product='portal'", portalUser).role,
      "editor",
    );
    assert.equal(
      store.one("SELECT status FROM grants WHERE id=? AND product='engineering-documents'", docsUser).status,
      "revoked",
    );
    assert.equal(store.activeGrant(docsUser, "engineering-documents"), undefined);
    assert.equal(store.activeGrant(identityAdmin, "identity"), undefined);
    assert.equal(store.activeGrant(globalAdmin, "portal"), undefined);
    assert.equal(
      store.one("SELECT status FROM grants WHERE id=? AND product='portal'", globalAdmin).status,
      "pending",
    );
    assert.equal(store.activeGrant(explicitAdmin, "portal"), undefined);
    assert.equal(
      store.one("SELECT status FROM grants WHERE id=? AND product='portal'", explicitAdmin).status,
      "pending",
    );
    const discrepancies = store.all("SELECT kind,id FROM migration_discrepancies");
    assert.ok(
      discrepancies.some(
        (row) => row.kind === "review-product-grant" && row.id === identityAdmin + "/identity",
      ),
    );
    assert.ok(
      discrepancies.some(
        (row) => row.kind === "review-product-grant" && row.id === explicitAdmin + "/portal",
      ),
    );
    assert.ok(
      discrepancies.some(
        (row) => row.kind === "legacy-implicit-access" && row.id === globalAdmin,
      ),
    );
  } finally {
    store.db.close();
  }
});

test("Auth0 Action emits audience-limited claims and factor timestamp, fails closed on network error", async () => {
  const args = {
    client: { client_id: "docs-web" },
    resource_server: { identifier: "https://api.docs.onesa.eu" },
    authentication: {
      methods: [{ name: "mfa", timestamp: new Date().toISOString() }],
    },
    user: { user_id: "test", email_verified: true },
    secrets: {
      POLICY_URL: "https://identity-admin.onesa.test/internal/decision",
      POLICY_ORIGIN: "https://identity-admin.onesa.test",
      POLICY_KEY: "test",
    },
  };
  const original = globalThis.fetch;
  const claims = {};
  let denied = false;
  const api = {
    access: { deny: () => (denied = true) },
    accessToken: { setCustomClaim: (k, v) => (claims[k] = v) },
  };
  try {
    const id = randomUUID();
    globalThis.fetch = async () =>
      Response.json({
        user_id: id,
        roles: ["editor"],
        product: "engineering-documents",
      });
    await action.onExecutePostLogin(args, api);
    assert.equal(claims["https://onesa.eu/claims/user_id"], id);
    assert.deepEqual(claims["https://onesa.eu/claims/products"], [
      "engineering-documents",
    ]);
    assert.ok(claims["https://onesa.eu/claims/mfa_time"]);
    globalThis.fetch = async () => {
      throw Error("Controlled outage");
    };
    await action.onExecutePostLogin(args, api);
    assert.equal(denied, true);
  } finally {
    globalThis.fetch = original;
  }
});

test("Auth0 Action never sends the policy bearer key to a decorated or non-policy URL", async () => {
  const original = globalThis.fetch;
  let requested = false, denied = false;
  globalThis.fetch = async () => {
    requested = true;
    return Response.json({ selfservice: true });
  };
  try {
    const api = { access: { deny: () => (denied = true) } };
    const base = {
      client: { client_id: "account-ui" },
      user: { user_id: "auth0|fixture", email_verified: true },
      secrets: {
        POLICY_URL: "https://identity-admin.onesa.test/internal/decision",
        POLICY_ORIGIN: "https://identity-admin.onesa.test",
        POLICY_KEY: "controlled-policy-key",
      },
    };
    for (const POLICY_URL of [
      "http://identity-admin.onesa.test/internal/decision",
      "https://attacker.invalid/internal/decision",
      "https://identity-admin.onesa.test/collect",
      "https://identity-admin.onesa.test/internal/decision?forward=1",
      "https://user:pass@identity-admin.onesa.test/internal/decision",
    ]) {
      requested = false;
      denied = false;
      await action.onExecutePostLogin(
        { ...base, secrets: { ...base.secrets, POLICY_URL } },
        api,
      );
      assert.equal(denied, true, POLICY_URL);
      assert.equal(requested, false, POLICY_URL);
    }
    requested = false;
    denied = false;
    await action.onExecutePostLogin(
      { ...base, secrets: { ...base.secrets, POLICY_ORIGIN: "https://attacker.invalid" } },
      api,
    );
    assert.equal(denied, true);
    assert.equal(requested, false);
    requested = false;
    denied = false;
    const { POLICY_ORIGIN, ...missingOrigin } = base.secrets;
    await action.onExecutePostLogin(
      { ...base, secrets: missingOrigin },
      api,
    );
    assert.equal(denied, true);
    assert.equal(requested, false);
  } finally {
    globalThis.fetch = original;
  }
});

test("Account distinguishes a verified OIDC identity with an unverified email from an invalid identity", async (t) => {
  const { store, call, setRedeem } = await fixture(t, { verification: {} });
  async function finish(path, claims) {
    setRedeem(async () => claims);
    const started = await call(path);
    const params = new URL(started.headers.get("location")).searchParams;
    return call("/callback?code=fixture&state=" + params.get("state"), "GET", undefined,
      { cookie: started.headers.getSetCookie()[0].split(";")[0] });
  }
  const identity = { iss: env.issuer, sub: "auth0|fixture", email: "fixture@example.test", email_verified: false };
  const invalid = await finish("/register", { ...identity, sub: "" });
  assert.equal(invalid.status, 502);
  assert.doesNotMatch(await invalid.text(), /Confirm your email|Send the email again/);

  const unverified = await finish("/register?audience=admin", identity);
  assert.equal(unverified.status, 403);
  const html = await unverified.text();
  const [, resend] = html.match(/href="([^"]+)">Send the email again/);
  assert.equal(resend.replaceAll("&amp;", "&"), "/login?audience=admin&email_verification=resend");
  const restarted = await call(resend.replaceAll("&amp;", "&"));
  const params = new URL(restarted.headers.get("location")).searchParams;
  assert.equal(params.get("prompt"), "login");
  assert.equal(params.get("max_age"), "0");
  assert.equal(params.get("onesa_email_verification"), "resend");
  assert.equal(params.get("code_challenge_method"), "S256");
  assert.equal(unverified.headers.has("set-cookie"), false);
  assert.equal(store.lookup(env.issuer, identity.sub), undefined);
});

test("only the Account Action can request one verification email job per subject during the cooldown", async (t) => {
  const verification = { origin: "https://verification-fixture.eu.auth0.com",
    clientId: "dedicated-verification-fixture", clientSecret: "synthetic-secret" };
  const { store, call } = await fixture(t, { verification });
  const subject = "auth0|email-fixture";
  const requests = [];
  let failProvider = false;
  t.mock.method(globalThis, "fetch", async (url, options) => {
    requests.push(url);
    assert.equal(options.redirect, "error");
    if (url === verification.origin + "/oauth/token") {
      assert.deepEqual(JSON.parse(options.body), {
        grant_type: "client_credentials", audience: verification.origin + "/api/v2/",
        scope: "update:users", client_id: verification.clientId, client_secret: verification.clientSecret,
      });
      return Response.json({ token_type: "Bearer", access_token: "synthetic-management-token" });
    }
    assert.equal(url, verification.origin + "/api/v2/jobs/verification-email");
    assert.deepEqual(JSON.parse(options.body), { user_id: subject, client_id: env.clientId });
    if (failProvider) throw Error("provider unavailable");
    return new Response(null, { status: 201 });
  });
  const send = (user = subject, client = env.clientId, token = env.policyKey) =>
    call("/internal/email-verification", "POST", JSON.stringify({ subject: user, client }),
      { authorization: "Bearer " + token });
  assert.equal((await send(subject, env.clientId, "wrong")).status, 401);
  assert.equal((await send(subject, "docs-web")).status, 403);
  assert.equal((await send("fixture@example.test")).status, 403);
  assert.deepEqual(requests, []);
  const outcomes = await Promise.all([send(), send()]);
  assert.deepEqual(outcomes.map(result => result.status).sort(), [202, 429]);
  assert.equal(requests.length, 2);
  assert.equal(store.lookup(env.issuer, subject), undefined);
  assert.equal(store.one("SELECT count(*) AS n FROM sessions").n, 0);
  store.run("UPDATE verification_email_limit SET next=0");
  failProvider = true;
  assert.equal((await send()).status, 503);
  assert.equal((await send()).status, 429);
  assert.equal(requests.length, 4);
});

test("the unverified Auth0 Action only requests email after a fresh password check and always denies access", async (t) => {
  const network = t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, env.origin + "/internal/email-verification");
    assert.equal(options.headers.authorization, "Bearer " + env.policyKey);
    assert.equal(options.redirect, "error");
    assert.deepEqual(JSON.parse(options.body), { subject: "auth0|fixture", client: env.clientId });
    return new Response(null, { status: 202 });
  });
  const denied = [];
  const api = { access: { deny: message => denied.push(message) } };
  const event = {
    client: { client_id: env.clientId },
    user: { user_id: "auth0|fixture", email_verified: false },
    connection: { strategy: "auth0" },
    authentication: { methods: [{ name: "pwd", timestamp: new Date().toISOString() }] },
    transaction: { protocol: "oidc-basic-profile", prompt: ["login"] },
    request: { query: { max_age: "0", onesa_email_verification: "resend" } },
    secrets: { ACCOUNT_CLIENT_ID: env.clientId, POLICY_ORIGIN: env.origin,
      POLICY_URL: env.origin + "/internal/decision", POLICY_KEY: env.policyKey },
  };
  for (const override of [
    { client: { client_id: "docs-web" } },
    { resource_server: { identifier: "https://api.docs.onesa.eu" } },
    { authentication: { methods: [] } },
    { transaction: { protocol: "oidc-basic-profile", prompt: ["none"] } },
    { transaction: { protocol: "oauth2-refresh-token" } },
    { request: { query: {} } },
  ])
    await action.onExecutePostLogin({ ...event, ...override }, api);
  assert.equal(network.mock.callCount(), 0);
  assert.equal(denied.length, 6);
  await action.onExecutePostLogin(event, api);
  assert.equal(network.mock.callCount(), 1);
  assert.equal(denied.at(-1), "Onesa email verification request accepted.");
});

test("a product sign-in by an unverified password account is told to verify its email", async (t) => {
  const network = t.mock.method(globalThis, "fetch", async () => new Response(null, { status: 500 }));
  const denied = [];
  const api = { access: { deny: message => denied.push(message) } };
  const secrets = { ACCOUNT_CLIENT_ID: env.clientId, INFRASTRUCTURE_SSO_CLIENT_ID: "infrastructure-access",
    POLICY_ORIGIN: env.origin, POLICY_URL: env.origin + "/internal/decision", POLICY_KEY: env.policyKey };
  const event = {
    client: { client_id: "pasofi-web" },
    resource_server: { identifier: "https://api.pasofi.mobile.onesa.eu" },
    user: { user_id: "auth0|new-customer", email_verified: false },
    connection: { strategy: "auth0" },
    authentication: { methods: [{ name: "pwd", timestamp: new Date().toISOString() }] },
    transaction: { protocol: "oidc-basic-profile" },
    request: { query: {} },
    secrets,
  };
  await action.onExecutePostLogin(event, api);
  assert.deepEqual(denied, ["Onesa email verification is required."]);
  for (const override of [
    { client: { client_id: "infrastructure-access" } },
    { authentication: { methods: [] } },
    { authentication: { methods: [{ name: "pwd", timestamp: new Date(Date.now() - 600000).toISOString() }] } },
    { connection: { strategy: "google-oauth2" }, user: { user_id: "google-oauth2|123", email_verified: false } },
    { transaction: { protocol: "oauth2-refresh-token" } },
  ]) await action.onExecutePostLogin({ ...event, ...override }, api);
  assert.deepEqual(denied.slice(1), Array(5).fill("Onesa access is unavailable for this application."));
  assert.equal(network.mock.callCount(), 0, "a product sign-in never triggers the Account email job");
});

test("password recovery reports provider timeout as 503 without success audit", async (t) => {
  const { store, call, login } = await fixture(t, {
    connection: "Username-Password-Authentication",
  });
  const user = await login("identity-admin", "/account");
  const account = await call("/account", "GET", undefined, { cookie: user.cookie });
  const csrf = (await account.text()).match(/name="csrf" value="([^"]+)"/)[1];
  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; });
  globalThis.fetch = async () => { throw new TypeError("provider unavailable"); };
  const result = await call(
    "/account/recovery",
    "POST",
    new URLSearchParams({ csrf }),
    { cookie: user.cookie, origin: env.origin },
  );
  assert.equal(result.status, 503);
  assert.match(await result.text(), /<h1>Email not confirmed<\/h1>/);
  assert.equal(
    store.one("SELECT 1 FROM audit WHERE action='request-password-recovery'"),
    undefined,
  );
  // Ambiguous delivery must not allow repeated password reset messages.
  const retry = await call(
    "/account/recovery",
    "POST",
    new URLSearchParams({ csrf }),
    { cookie: user.cookie, origin: env.origin },
  );
  assert.equal(retry.status, 429);
});

test("unrelated Diaspora Unlocked cannot be assigned an Onesa product role", () => {
  assert.equal(Object.hasOwn(products, "diaspora-unlocked"), false);
  const store = openStore(":memory:");
  try {
    const account = store.register(env.issuer, "oidc|external-test", "external@onesa.test");
    assert.throws(
      () => store.change("admin", account.id, account.revision, {
        kind: "grant", product: "diaspora-unlocked", role: "user", status: "active",
      }),
      /Invalid product role/,
    );
    assert.equal(store.activeGrant(account.id, "diaspora-unlocked"), undefined);
  } finally {
    store.db.close();
  }
});

test("verified email change preserves stable user ID, grants, and audit trail", (t) => {
  const store = openStore(":memory:");
  t.after(() => store.db.close());
  const original = store.register(env.issuer, "oidc|stable", "old@onesa.test");
  store.change("test", original.id, 1, { kind: "status", status: "active" });
  store.change("test", original.id, 2, {
    kind: "grant", product: "farmer", role: "user", status: "active",
  });
  const updated = store.register(env.issuer, "oidc|stable", "NEW@onesa.test");
  assert.equal(updated.id, original.id);
  assert.equal(updated.email, "new@onesa.test");
  assert.equal(store.activeGrant(original.id, "farmer").role, "user");
  assert.equal(store.one("SELECT action FROM audit WHERE action='verified-email-change'").action, "verified-email-change");
  const other = store.register(env.issuer, "oidc|other", "other@onesa.test");
  assert.throws(
    () => store.register(env.issuer, "oidc|stable", "other@onesa.test"),
    /ownership verification/,
  );
  assert.equal(store.lookup(env.issuer, "oidc|stable").email, "new@onesa.test");
  assert.equal(store.lookup(env.issuer, "oidc|other").id, other.id);
  assert.throws(
    () => store.register(env.issuer, "oidc|stable", "not-an-email"),
    /Verified address required/,
  );
  assert.equal(store.lookup(env.issuer, "oidc|stable").email, "new@onesa.test");
});

test("OIDC callback preserves a validated invitation destination", async (t) => {
  const { call } = await fixture(t);
  const invitation = "a".repeat(43);
  const start = await call("/login?invite=" + invitation);
  assert.equal(start.status, 303);
  const params = new URL(start.headers.get("location")).searchParams;
  const flow = start.headers.getSetCookie()[0].split(";")[0];
  const result = await call(
    "/callback?code=controlled&state=" + encodeURIComponent(params.get("state")),
    "GET", undefined, { cookie: flow },
  );
  assert.equal(result.status, 303);
  assert.equal(result.headers.get("location"), "/account?invite=" + invitation);
});

test("legacy import rejects duplicate Engineering membership owners atomically", () => {
  const store = openStore(":memory:");
  try {
    const id = randomUUID();
    const snapshot = {
      version: 1,
      accounts: [
        { id, email: "engineering@onesa.test", status: "active", role: "member" },
      ],
      grants: [],
      docs: [
        { id, membership_id: randomUUID(), enabled: true },
        { id, membership_id: randomUUID(), enabled: false },
      ],
      registrations: [],
      drone_memberships: [],
    };
    assert.throws(
      () => applySnapshot(store, "duplicate-engineering-owner", snapshot, [], env.issuer),
      /Duplicate Engineering membership owner/,
    );
    assert.equal(store.one("SELECT count(*) AS n FROM accounts").n, 0);
    assert.equal(
      store.one("SELECT count(*) AS n FROM sqlite_master WHERE type='table' AND name='legacy_inventory'").n,
      0,
    );
    assert.equal(store.one("SELECT count(*) AS n FROM imports").n, 0);
    assert.equal(store.one("SELECT count(*) AS n FROM audit").n, 0);
  } finally {
    store.db.close();
  }
});

test("legacy import rejects ambiguous email ownership atomically and normalizes accepted contacts", () => {
  const store = openStore(":memory:");
  try {
    const first = randomUUID(), second = randomUUID();
    const snapshot = {
      version: 1,
      accounts: [
        { id: first, email: " First@Onesa.Test ", status: "active", role: "member" },
        { id: second, email: "first@onesa.test", status: "active", role: "member" },
      ],
      grants: [], docs: [], registrations: [], drone_memberships: [],
    };
    assert.throws(
      () => applySnapshot(store, "duplicate-contacts", snapshot, [], env.issuer),
      /Conflicting account snapshot/,
    );
    assert.equal(store.one("SELECT count(*) AS n FROM accounts").n, 0);
    assert.equal(store.one("SELECT count(*) AS n FROM imports").n, 0);
    assert.equal(store.one("SELECT count(*) AS n FROM audit").n, 0);
    const existing = store.register(env.issuer, "fixture|existing", "occupied@onesa.test");
    snapshot.accounts[1].email = "OCCUPIED@onesa.test";
    assert.throws(
      () => applySnapshot(store, "existing-contact", snapshot, [], env.issuer),
      /Conflicting account snapshot/,
    );
    assert.deepEqual(store.all("SELECT id FROM accounts").map(row => row.id), [existing.id]);
    assert.equal(store.one("SELECT count(*) AS n FROM imports").n, 0);
    snapshot.accounts[1].email = "second@onesa.test";
    assert.equal(applySnapshot(store, "deduplicated", snapshot, [], env.issuer).accounts, 2);
    assert.equal(store.one("SELECT email FROM accounts WHERE id=?", first).email, "first@onesa.test");
    assert.equal(store.one("SELECT email FROM accounts WHERE id=?", second).email, "second@onesa.test");
  } finally {
    store.db.close();
  }
});

test("legacy import refuses malformed contact addresses without leaving an account", () => {
  for (const email of [
    "not-an-email",
    "missing-domain@example",
    "embedded space@onesa.test",
    "x".repeat(250) + "@onesa.test",
  ]) {
    const store = openStore(":memory:");
    try {
      const snapshot = {
        version: 1,
        accounts: [{ id: randomUUID(), email, status: "active", role: "member" }],
        grants: [], docs: [], registrations: [], drone_memberships: [],
      };
      assert.throws(
        () => applySnapshot(store, "invalid-email", snapshot, [], env.issuer),
        /Conflicting account snapshot/,
      );
      assert.equal(store.one("SELECT count(*) AS n FROM accounts").n, 0);
      assert.equal(store.one("SELECT count(*) AS n FROM imports").n, 0);
    } finally {
      store.db.close();
    }
  }
});

test("legacy import rejects unknown Drone tenant roles atomically", () => {
  const store = openStore(":memory:");
  try {
    const id = randomUUID();
    const snapshot = {
      version: 1,
      accounts: [
        { id, email: "drone-user@onesa.test", status: "active", role: "member" },
      ],
      grants: [],
      docs: [],
      registrations: [],
      drone_memberships: [
        {
          user_id: id,
          tenant_id: randomUUID(),
          role: "superadmin",
          label: "Unexpected elevated role",
        },
      ],
    };
    assert.throws(
      () => applySnapshot(store, "invalid-drone-role", snapshot, [], env.issuer),
      /Invalid source reference or product role/,
    );
    assert.equal(store.one("SELECT count(*) AS n FROM accounts").n, 0);
    assert.equal(
      store.one("SELECT count(*) AS n FROM sqlite_master WHERE type='table' AND name='legacy_inventory'").n,
      0,
    );
    assert.equal(store.one("SELECT count(*) AS n FROM imports").n, 0);
    assert.equal(store.one("SELECT count(*) AS n FROM audit").n, 0);
  } finally {
    store.db.close();
  }
});

test("transient OIDC token-exchange failure preserves the one-use invitation for retry", async (t) => {
  const { call, store, setRedeem } = await fixture(t);
  const invitation = store.invite("identity-admin", "new-invitee@onesa.test");
  const start = await call("/register?invite=" + invitation);
  const params = new URL(start.headers.get("location")).searchParams;
  const flow = start.headers.getSetCookie()[0].split(";")[0];

  setRedeem(async () => { throw new Error("temporary token endpoint outage"); });
  const failed = await call(
    "/callback?code=controlled&state=" + encodeURIComponent(params.get("state")),
    "GET", undefined, { cookie: flow },
  );
  assert.equal(failed.status, 503);
  assert.ok((await failed.text()).includes('href="/login?audience=user&amp;invite=' + invitation + '"'));
  assert.equal(store.one("SELECT count(*) AS n FROM invites").n, 1);
  assert.equal(store.one("SELECT count(*) AS n FROM accounts WHERE email='identity-admin@onesa.test'").n, 1);

  setRedeem(async () => ({
    iss: env.issuer,
    sub: "oidc|new-invitee",
    email_verified: true,
    email: "new-invitee@onesa.test",
  }));
  const retry = await call("/login?audience=user&invite=" + invitation);
  const retryParams = new URL(retry.headers.get("location")).searchParams;
  const retryFlow = retry.headers.getSetCookie()[0].split(";")[0];
  const completed = await call(
    "/callback?code=controlled&state=" + encodeURIComponent(retryParams.get("state")),
    "GET", undefined, { cookie: retryFlow },
  );
  assert.equal(completed.status, 303);
  assert.equal(completed.headers.get("location"), "/account?invite=" + invitation);
  assert.equal(store.one("SELECT count(*) AS n FROM invites").n, 0);
  assert.equal(store.one("SELECT count(*) AS n FROM accounts WHERE email='identity-admin@onesa.test'").n, 1);
  assert.equal(store.lookup(env.issuer, "oidc|new-invitee").email, "new-invitee@onesa.test");
  assert.equal(store.lookup(env.issuer, "oidc|new-invitee").status, "pending");
});
 
test("provider cancellation retry preserves invitation and restricts return destinations", async (t) => {
  const { call } = await fixture(t);
  const invitation = "b".repeat(43);
  const start = await call("/register?invite=" + invitation);
  const state = new URL(start.headers.get("location")).searchParams.get("state");
  const flow = start.headers.getSetCookie()[0].split(";")[0];
  const cancelled = await call(
    "/callback?error=access_denied&state=" + encodeURIComponent(state),
    "GET", undefined, { cookie: flow },
  );
  assert.equal(cancelled.status, 403);
  const html = await cancelled.text();
  assert.ok(html.includes('href="/login?audience=user&amp;invite=' + invitation + '"'));
  const restarted = await call("/login?audience=user&invite=" + invitation);
  const params = new URL(restarted.headers.get("location")).searchParams;
  const retryFlow = restarted.headers.getSetCookie()[0].split(";")[0];
  const success = await call(
    "/callback?code=controlled&state=" + encodeURIComponent(params.get("state")),
    "GET", undefined, { cookie: retryFlow },
  );
  assert.equal(success.status, 303);
  assert.equal(success.headers.get("location"), "/account?invite=" + invitation);

  const malicious = await call("/login?return=" + encodeURIComponent("https://attacker.invalid/"));
  const maliciousParams = new URL(malicious.headers.get("location")).searchParams;
  const maliciousFlow = malicious.headers.getSetCookie()[0].split(";")[0];
  const denied = await call(
    "/callback?error=access_denied&state=" + encodeURIComponent(maliciousParams.get("state")),
    "GET", undefined, { cookie: maliciousFlow },
  );
  assert.ok((await denied.text()).includes('href="/login"'));
});

test("completing another sign-in retires only the Account session replaced in that browser", async t => {
  const { call, login } = await fixture(t);
  const firstBrowser = await login("member", "/account");
  const otherBrowser = await login("member", "/account");
  const start = await call("/login", "GET", undefined, { cookie: firstBrowser.cookie });
  const flow = start.headers.getSetCookie()[0].split(";")[0];
  const state = new URL(start.headers.get("location")).searchParams.get("state");
  const signedIn = await call("/callback?code=controlled&state=" + state, "GET", undefined,
    { cookie: [firstBrowser.cookie, flow].join("; ") });
  assert.equal(signedIn.status, 303);
  const replacement = signedIn.headers.getSetCookie()[0].split(";")[0];
  assert.notEqual(replacement, firstBrowser.cookie);
  const account = async cookie => (await call("/account", "GET", undefined, { cookie })).text();
  assert.match(await account(firstBrowser.cookie), /<h1>One account, all of Onesa<\/h1>/);
  assert.match(await account(replacement), /member@onesa.test/);
  assert.match(await account(otherBrowser.cookie), /member@onesa.test/);
});

test("Account revokes the local session before the optional Auth0 sign-out handoff", async (t) => {
  for (const auth0LogoutEnabled of [false, true]) {
    const { call, login } = await fixture(t, { auth0LogoutEnabled });
    const member = await login("logout-test", "/account");
    const headers = { cookie: member.cookie, origin: env.origin };
    const account = await (await call("/account", "GET", undefined, headers)).text();
    const csrf = account.match(/name="csrf" value="([^"]+)"/)[1];
    const denied = await call("/logout", "POST", new URLSearchParams({ csrf: "invalid" }), headers);
    assert.equal(denied.status, 403);
    const logout = await call("/logout", "POST", new URLSearchParams({ csrf }), headers);
    assert.equal(logout.status, auth0LogoutEnabled ? 200 : 303);
    assert.equal(logout.headers.getSetCookie().filter(value => value.includes("Max-Age=0")).length, 2);
    if (auth0LogoutEnabled) {
      assert.equal(logout.headers.get("location"), null);
      assert.equal(logout.headers.get("referrer-policy"), "no-referrer");
      const body = await logout.text();
      const refresh = body.match(/<meta http-equiv="refresh" content="0;url=([^"]+)">/)[1];
      assert.ok(body.includes('href="' + refresh + '">Continue signing out</a>'));
      const destination = new URL(refresh.replaceAll("&amp;", "&"));
      assert.equal(destination.origin + destination.pathname, env.issuer + "oidc/logout");
      assert.deepEqual(Object.fromEntries(destination.searchParams), {
        client_id: env.clientId, post_logout_redirect_uri: env.origin,
      });
    } else {
      assert.equal(logout.headers.get("location"), "/account");
    }
    const replay = await (await call("/account", "GET", undefined, headers)).text();
    assert.match(replay, /<h1>One account, all of Onesa<\/h1>/);
    // Sign out from a tab whose Account session already ended: the browser is
    // still cleared and, when enabled, sent on to end the provider session.
    const stale = await call("/logout", "POST", new URLSearchParams({ csrf }), headers);
    assert.equal(stale.status, auth0LogoutEnabled ? 200 : 303);
    assert.equal(stale.headers.getSetCookie().filter(value => value.includes("Max-Age=0")).length, 2);
    if (auth0LogoutEnabled) assert.match(await stale.text(), /oidc\/logout\?client_id=/);
    else assert.equal(stale.headers.get("location"), "/account");
    const crossSite = await call("/logout", "POST", new URLSearchParams({ csrf }),
      { cookie: member.cookie, origin: "https://outside.test" });
    assert.equal(crossSite.status, 403);
    assert.equal(crossSite.headers.has("set-cookie"), false);
  }
});

test("unknown Account addresses lead back to the account", async (t) => {
  const { call } = await fixture(t);
  const missing = await call("/no-such-page");
  assert.equal(missing.status, 404);
  assert.match(await missing.text(), /href="\/account">Open your account<\/a>/);
});

test("a stale tab does not consume the current browser's sign-in challenge", async (t) => {
  const { call } = await fixture(t);
  const first = await call("/login");
  const current = await call("/login?return=/admin");
  const state = (start) => new URL(start.headers.get("location")).searchParams.get("state");
  const cookie = current.headers.getSetCookie()[0].split(";")[0];
  const finish = (start) => call("/callback?code=controlled&state=" + state(start),
    "GET", undefined, { cookie });
  assert.equal((await finish(first)).status, 400);
  const signedIn = await finish(current);
  assert.equal(signedIn.status, 303);
  assert.equal(signedIn.headers.get("location"), "/admin");
  assert.equal((await finish(current)).status, 400);
});

test("Identity administration lists reviewable accounts first and opens a single search result", async (t) => {
  const { call, login, store } = await fixture(t);
  const active = store.register(env.issuer, "fixture|active-account", "a-account@example.test");
  store.change("test", active.id, active.revision, { kind: "status", status: "active" });
  const review = store.register(env.issuer, "fixture|pending-request", "z-request@example.test");
  store.requestAccess(review.id, "pasofi");
  const admin = await login("identity-admin");
  const headers = { cookie: admin.cookie };
  const page = await (await call("/admin", "GET", undefined, headers)).text();
  assert.match(page, /<h2>Pending requests<\/h2>[\s\S]*z-request@example\.test[\s\S]*<h2>Other accounts<\/h2>[\s\S]*a-account@example\.test/);
  assert.doesNotMatch(page, /<details class="admin-account" open>/);
  assert.match(page, /<!--email_off-->z-request@example\.test<!--\/email_off-->/);
  assert.match(page, /<optgroup label="PasoFi">[\s\S]*value="pasofi\/administrator">PasoFi · Administrator/);
  for (const query of ["?q=Z-REQUEST", "?id=" + review.id]) {
    const result = await (await call("/admin" + query, "GET", undefined, headers)).text();
    assert.match(result, /<details class="admin-account" open><summary><strong><!--email_off-->z-request@example\.test/);
    assert.doesNotMatch(result, /<summary><strong><!--email_off-->a-account@example\.test/);
  }
});

test("administrator request deletion removes only pending requests and records the decision", async t => {
  const { call, login, store, admin } = await fixture(t);
  const member = store.register(env.issuer, "oidc|request-member", "request-member@onesa.test", "", "user");
  const staff = store.register(env.issuer, "oidc|product-reviewer", "product-reviewer@onesa.test");
  store.change(admin.id, staff.id, staff.revision, { kind: "status", status: "active" });
  store.change(admin.id, staff.id, staff.revision + 1, { kind: "grant", product: "pasofi", role: "administrator", status: "active" });
  store.requestAccess(member.id, "pasofi");
  store.requestRegistration(member.id, "admin", "pasofi", "farmer");
  const revision = () => store.lookup(env.issuer, "oidc|request-member").revision;
  store.change(admin.id, member.id, revision(), { kind: "grant", product: "factory", role: "user", status: "active" });
  const central = await login("identity-admin");
  const scoped = await login("product-reviewer", "/admin?product=pasofi");
  const detail = who => ({ cookie: who.cookie, origin: env.origin });
  const csrf = who => store.one("SELECT csrf FROM sessions WHERE hash=?", digest(who.cookie.split("=")[1])).csrf;
  const remove = (who, fields, inspectedRevision = revision(), origin = env.origin) =>
    call("/admin/change", "POST", new URLSearchParams({
      csrf: csrf(who), id: member.id, revision: inspectedRevision, status: "deleted", ...fields,
    }), { cookie: who.cookie, origin });
  const registration = { kind: "registration", tier: "user" };
  const access = { kind: "review", assignment: "pasofi/customer" };
  const productAdmin = { kind: "product-administrator-review", product: "pasofi" };
  const accountPage = async () => (await call("/admin?id=" + member.id, "GET", undefined, detail(central))).text();
  const scopePage = async () => (await call("/admin?product=pasofi", "GET", undefined, detail(scoped))).text();
  assert.equal((await accountPage()).match(/>Delete request<\/button>/g).length, 2);
  assert.match(await scopePage(), /request-member@onesa\.test[\s\S]*Delete request/);
  assert.equal((await remove(scoped, registration)).status, 403);
  assert.equal((await remove(scoped, { ...productAdmin, product: "farmer" })).status, 403);
  assert.equal((await remove(central, access, revision(), "https://example.net")).status, 403);
  const stale = revision();
  assert.equal((await remove(central, registration)).status, 303);
  assert.equal(registrations(store.db, member.id).has("user"), false);
  assert.equal((await remove(central, access, stale)).status, 409);
  assert.equal((await remove(central, access)).status, 303);
  assert.equal(store.one("SELECT 1 FROM grants WHERE id=? AND product='pasofi'", member.id), undefined);
  assert.equal((await remove(scoped, productAdmin)).status, 303);
  assert.equal(productAdministratorRequests(store.db, member.id).has("pasofi"), false);
  assert.equal(productAdministratorRequests(store.db, member.id).get("farmer"), "pending");
  assert.equal((await remove(central, { ...access, assignment: "factory/user" })).status, 409);
  assert.equal(store.one("SELECT status FROM grants WHERE id=? AND product='factory'", member.id).status, "active");
  assert.equal(store.lookup(env.issuer, "oidc|request-member").status, "pending");
  assert.doesNotMatch(await scopePage(), /request-member@onesa\.test/);
  assert.doesNotMatch(await accountPage(), />Delete request<\/button>/);
  assert.equal(store.one("SELECT count(*) AS n FROM audit WHERE target=? AND json_extract(detail,'$.status')='deleted'", member.id).n, 3);
  store.requestRegistration(member.id, "user");
  store.requestAccess(member.id, "pasofi");
  store.requestRegistration(member.id, "admin", "pasofi");
  assert.equal(registrations(store.db, member.id).get("user"), "pending");
  assert.equal(store.one("SELECT status FROM grants WHERE id=? AND product='pasofi'", member.id).status, "pending");
  assert.equal(productAdministratorRequests(store.db, member.id).get("pasofi"), "pending");
});

test("an administrator's status control reflects each persisted account state", async (t) => {
  const { call, login, store } = await fixture(t);
  const user = store.register(env.issuer, "fixture|user", "user@example.test");
  const admin = await login("identity-admin");
  for (const status of ["pending", "active", "suspended", "rejected"]) {
    if (status !== "pending") {
      const { revision } = store.lookup(env.issuer, "fixture|user");
      store.change("test", user.id, revision, { kind: "status", status });
    }
    const page = await call("/admin?id=" + user.id, "GET", undefined, { cookie: admin.cookie });
    const html = await page.text();
    const select = html.match(/Account status<select name="status">(.*?)<\/select>/s)[1];
    assert.deepEqual([...select.matchAll(/<option value="([^"]+)" selected>([^<]+)<\/option>/g)].map(match => match.slice(1)),
      [[status, status[0].toUpperCase() + status.slice(1)]]);
  }
});

test("rollback replay rejects conflicting or malformed account contacts atomically", () => {
  const source = openStore(":memory:");
  const restored = openStore(":memory:");
  try {
    const id = randomUUID();
    const snapshot = {
      version: 1,
      accounts: [{ id, email: "original@onesa.test", status: "active", role: "member" }],
      grants: [], docs: [], registrations: [], drone_memberships: [],
    };
    for (const s of [source, restored])
      applySnapshot(s, "recovery-contacts", snapshot, [], env.issuer);
    const newcomer = source.register(env.issuer, "provider|new", "new@onesa.test");
    const delta = rollbackDelta(source, "recovery-contacts");
    const baseline = restored.one("SELECT max(seq) AS seq FROM audit").seq;
    const tampered = structuredClone(delta);
    tampered.events[0].detail = '{"tampered":true}';
    assert.throws(() => replayDelta(restored, tampered), /Recovery audit chain integrity failure/);
    assert.equal(restored.one("SELECT max(seq) AS seq FROM audit").seq, baseline);

    const collision = structuredClone(delta);
    collision.changed[0].account.email = "original@onesa.test";
    assert.throws(
      () => replayDelta(restored, collision),
      /Conflicting recovered contact ownership/,
    );
    assert.equal(restored.lookup(env.issuer, "provider|new"), undefined);
    assert.equal(restored.one("SELECT max(seq) AS seq FROM audit").seq, baseline);

    for (const email of ["Not-An-Email", " NEW@onesa.test ", "new@onesa.test ", "new user@onesa.test", "new@onesa.test\t"]) {
      const malformed = structuredClone(delta);
      malformed.changed[0].account.email = email;
      assert.throws(
        () => replayDelta(restored, malformed),
        /Invalid recovered account state/,
      );
      assert.equal(restored.lookup(env.issuer, "provider|new"), undefined);
      assert.equal(restored.one("SELECT max(seq) AS seq FROM audit").seq, baseline);
    }
    const result = replayDelta(restored, delta);
    assert.equal(result.replay, false);
    assert.equal(restored.lookup(env.issuer, "provider|new").id, newcomer.id);
    assert.equal(restored.lookup(env.issuer, "provider|new").email, "new@onesa.test");
    assert.doesNotThrow(() => restored.verifyAuditChain());
  } finally {
    source.db.close();
    restored.db.close();
  }
});

test("first recovery replay rejects altered or extra provider links atomically", () => {
  const source = openStore(":memory:");
  const restored = openStore(":memory:");
  try {
    const id = randomUUID();
    const snapshot = {
      version: 1,
      accounts: [{ id, email: "verified@onesa.test", status: "active", role: "member" }],
      grants: [], docs: [], registrations: [], drone_memberships: [],
    };
    const proof = [{
      id, issuer: env.issuer, subject: "provider|verified",
      method: "dual-authentication", receipt: "independently-verified-receipt",
    }];
    for (const store of [source, restored])
      applySnapshot(store, "verified-link-recovery", snapshot, proof, env.issuer);
    source.change("test", id, 1, { kind: "status", status: "suspended" });
    const delta = rollbackDelta(source, "verified-link-recovery");
    const baseline = restored.one("SELECT max(seq) AS seq FROM audit").seq;
    const evidence = restored.one("SELECT evidence FROM links WHERE id=?", id).evidence;

    // Previously initial replay returned success even when a restored link
    // retained different ownership evidence from the recovered source.
    restored.run("UPDATE links SET evidence='unverified' WHERE id=?", id);
    assert.throws(
      () => replayDelta(restored, delta),
      /Recovery target has divergent provider links/,
    );
    assert.equal(restored.one("SELECT status FROM accounts WHERE id=?", id).status, "active");
    assert.equal(restored.one("SELECT max(seq) AS seq FROM audit").seq, baseline);
    restored.run("UPDATE links SET evidence=? WHERE id=?", evidence, id);

    // A second, unauthorized provider identity must not survive failover.
    restored.run(
      "INSERT INTO links VALUES(?,?,?,?)",
      "https://foreign-provider.invalid/", "provider|forged", id, "unverified",
    );
    assert.throws(
      () => replayDelta(restored, delta),
      /Recovery target has divergent provider links/,
    );
    assert.equal(restored.one("SELECT status FROM accounts WHERE id=?", id).status, "active");
    assert.equal(restored.one("SELECT max(seq) AS seq FROM audit").seq, baseline);
    restored.run("DELETE FROM links WHERE issuer=?", "https://foreign-provider.invalid/");

    assert.equal(replayDelta(restored, delta).replay, false);
    assert.equal(restored.lookup(env.issuer, "provider|verified").status, "suspended");
    assert.deepEqual(restored.all("SELECT * FROM links WHERE id=?", id),
      source.all("SELECT * FROM links WHERE id=?", id));
    assert.doesNotThrow(() => restored.verifyAuditChain());
  } finally {
    source.db.close();
    restored.db.close();
  }
});

test("first recovery replay rejects unjournaled drift in unchanged cutover accounts and grants", () => {
  const source = openStore(":memory:");
  const restored = openStore(":memory:");
  try {
    const baselineUser = randomUUID();
    const changedUser = randomUUID();
    const snapshot = {
      version: 1,
      accounts: [
        { id: baselineUser, email: "baseline@onesa.test", status: "active", role: "member" },
        { id: changedUser, email: "changed@onesa.test", status: "active", role: "member" },
      ],
      grants: [
        { id: baselineUser, product: "portal", role: "viewer", status: "active" },
      ],
      docs: [],
      registrations: [],
      drone_memberships: [],
    };
    for (const store of [source, restored])
      applySnapshot(store, "baseline-integrity", snapshot, [], env.issuer);
    source.change("test", changedUser, 1, { kind: "status", status: "suspended" });
    const delta = rollbackDelta(source, "baseline-integrity");

    // A privileged grant altered directly in an unchanged baseline account
    // has no audit event and is not represented by bundle.changed.
    restored.run(
      "UPDATE grants SET role='administrator' WHERE id=? AND product='portal'",
      baselineUser,
    );
    assert.throws(
      () => replayDelta(restored, delta),
      /divergent baseline grant inventory/,
    );
    assert.equal(restored.one("SELECT status FROM accounts WHERE id=?", changedUser).status, "active");
    restored.run(
      "UPDATE grants SET role='viewer' WHERE id=? AND product='portal'",
      baselineUser,
    );

    restored.run(
      "UPDATE accounts SET email='tampered@onesa.test' WHERE id=?",
      baselineUser,
    );
    assert.throws(
      () => replayDelta(restored, delta),
      /divergent baseline account inventory/,
    );
    assert.equal(restored.one("SELECT status FROM accounts WHERE id=?", changedUser).status, "active");
    restored.run(
      "UPDATE accounts SET email='baseline@onesa.test' WHERE id=?",
      baselineUser,
    );

    assert.equal(replayDelta(restored, delta).replay, false);
    assert.equal(restored.one("SELECT status FROM accounts WHERE id=?", changedUser).status, "suspended");
  } finally {
    source.db.close();
    restored.db.close();
  }
});

test("idempotent rollback replay also invalidates restored sessions, invites and challenges", () => {
  const source = openStore(":memory:");
  const restored = openStore(":memory:");
  try {
    const baselineUser = randomUUID();
    const snapshot = {
      version: 1,
      accounts: [{ id: baselineUser, email: "original@onesa.test", status: "active", role: "member" }],
      grants: [{ id: baselineUser, product: "portal", role: "viewer", status: "active" }],
      docs: [], registrations: [], drone_memberships: [],
    };
    for (const s of [source, restored])
      applySnapshot(s, "recovery-expiry", snapshot, [], env.issuer);
    const newcomer = source.register(env.issuer, "provider|fresh", "fresh@onesa.test");
    const delta = rollbackDelta(source, "recovery-expiry");
    assert.equal(replayDelta(restored, delta).replay, false);

    // Even when the changed-account journal has already been replayed, an
    // untouched baseline grant must not be able to acquire new privileges.
    restored.run(
      "UPDATE grants SET role='administrator' WHERE id=? AND product='portal'",
      baselineUser,
    );
    assert.throws(() => replayDelta(restored, delta), /divergent baseline grant inventory/);
    restored.run(
      "UPDATE grants SET role='viewer' WHERE id=? AND product='portal'",
      baselineUser,
    );

    // An idempotent retry must detect unjournaled data drift, not just the
    // fact that an identical audit sequence has already been applied.
    restored.run("UPDATE accounts SET status='active' WHERE id=?", newcomer.id);
    assert.throws(() => replayDelta(restored, delta), /divergent account state/);
    restored.run("UPDATE accounts SET status='pending' WHERE id=?", newcomer.id);

    restored.run("INSERT INTO grants VALUES(?,?,?,?)",
      newcomer.id, "farmer", "user", "active");
    assert.throws(() => replayDelta(restored, delta), /divergent grants/);
    restored.run("DELETE FROM grants WHERE id=?", newcomer.id);

    const evidence = restored.one("SELECT evidence FROM links WHERE id=?", newcomer.id).evidence;
    restored.run("UPDATE links SET evidence='tampered' WHERE id=?", newcomer.id);
    assert.throws(() => replayDelta(restored, delta), /divergent provider links/);
    restored.run("UPDATE links SET evidence=? WHERE id=?", evidence, newcomer.id);

    // Model credentials accidentally reintroduced from a restored backup.
    restored.run("INSERT INTO sessions VALUES(?,?,?,?,?)",
      digest("stale-session"), newcomer.id, "csrf", Date.now() + 600000, 0);
    restored.run("INSERT INTO invites VALUES(?,?,?)",
      digest("stale-invite"), "fresh@onesa.test", Date.now() + 600000);
    restored.run("INSERT INTO challenges VALUES(?,?,?,?,?,?)",
      digest("stale-flow"), "state", "nonce", "verifier", "/account", Date.now() + 600000);
    assert.equal(replayDelta(restored, delta).replay, true);
    for (const table of ["sessions", "invites", "challenges"])
      assert.equal(restored.one(`SELECT count(*) AS n FROM ${table}`).n, 0, table);
    assert.equal(restored.lookup(env.issuer, "provider|fresh").id, newcomer.id);
  } finally {
    source.db.close();
    restored.db.close();
  }
});

test("Security requires a dedicated audience, explicit Identity grant and separate organization membership", async t => {
  const resource = new Map([["https://security-api.onesa.eu",
    { product: "security", clients: ["security-web"] }]]);
  const { call, store, admin } = await fixture(t, { resources: resource });
  const subject = "oidc|security-member";
  const member = store.register(env.issuer, subject, "security-member@onesa.test", "", "user");
  store.change(admin.id, member.id, member.revision, { kind: "status", status: "active" });
  const decision = (client = "security-web") => call("/internal/decision", "POST",
    JSON.stringify({ subject, audience: "https://security-api.onesa.eu", client }),
    { authorization: "Bearer " + env.policyKey, "content-type": "application/json" });
  assert.equal((await decision()).status, 403, "shared registration does not grant Security access");
  store.requestAccess(member.id, "security");
  assert.deepEqual({ ...store.one(
    "SELECT role,status FROM grants WHERE id=? AND product='security'", member.id) },
    { role: "viewer", status: "pending" });
  assert.equal((await decision()).status, 403, "unapproved viewer requests do not grant access");
  assert.equal((await decision("unregistered-client")).status, 403);
  store.change(admin.id, member.id, store.lookup(env.issuer, subject).revision,
    { kind: "review", product: "security", role: "viewer", status: "active" });
  const accepted = await decision();
  assert.equal(accepted.status, 200);
  assert.deepEqual((await accepted.json()).roles, ["viewer"]);
  store.change(admin.id, member.id, store.lookup(env.issuer, subject).revision,
    { kind: "grant", product: "security", role: "viewer", status: "revoked" });
  assert.equal((await decision()).status, 403);
});


test("explicit Portal and product administrator grants always require MFA", async t => {
  const resources = new Map([
    ["https://api.portal.onesa.test", { product: "portal", clients: ["infrastructure-sso"] }],
    ["https://api.ai.onesa.test", { product: "ai", clients: ["ai-client"] }],
    ["https://api.security.onesa.test", { product: "security", clients: ["security-client"] }],
    ["https://api.factory.onesa.test", { product: "factory", clients: ["factory-client"], sharedAdminRole: "admin" }],
  ]);
  const { call, store, admin } = await fixture(t, { resources });
  const subject = "oidc|explicit-admin-mfa";
  const account = store.register(env.issuer, subject, "explicit-admin-mfa@onesa.test");
  const revision = () => store.lookup(env.issuer, subject).revision;
  store.change("bootstrap", account.id, revision(), { kind: "status", status: "active" });

  function grant(product, role, status = "active") {
    store.change(admin.id, account.id, revision(), { kind: "grant", product, role, status });
  }
  async function decide(product) {
    const [audience, resource] = [...resources].find(([, r]) => r.product === product);
    return call("/internal/decision", "POST",
      JSON.stringify({ subject, audience, client: resource.clients[0] }),
      { authorization: "Bearer " + env.policyKey });
  }
  for (const [product, role] of [
    ["portal", "administrator"],
    ["portal", "owner"],
    ["ai", "administrator"],
    ["security", "owner"],
    ["factory", "administrator"],
  ]) {
    grant(product, role);
    const response = await decide(product);
    assert.equal(response.status, 200, product + "/" + role);
    const decision = await response.json();
    assert.deepEqual(decision.roles, [role]);
    assert.equal(decision.require_mfa, true, product + "/" + role + " must require MFA");
  }
  grant("portal", "viewer");
  const viewer = await decide("portal");
  assert.equal(viewer.status, 200);
  const staff = await viewer.json();
  assert.deepEqual(staff.roles, ["viewer"], "non-admin viewer must not be promoted");
  assert.equal(staff.require_mfa, true, "every staff sign-in to an internal tool requires MFA");
  grant("ai", "user");
  const customer = await decide("ai");
  assert.equal(customer.status, 200);
  assert.equal((await customer.json()).require_mfa, undefined, "a product user signs in without the staff factor");
  grant("portal", "administrator");
  grant("portal", "administrator", "revoked");
  assert.equal((await decide("portal")).status, 403, "revoked Portal grant must fail closed");
  grant("portal", "administrator");
  store.change("bootstrap", account.id, revision(), { kind: "status", status: "suspended" });
  assert.equal((await decide("portal")).status, 403, "suspended administrator must fail closed");
});

test("a seller invitation requests approval only after matching verified signup", async t => {
  const resources = new Map(env.resources);
  resources.set("https://api.pasofi.mobile.onesa.eu", { product: "pasofi", clients: ["pasofi-web"] });
  const { call, store, setRedeem } = await fixture(t, { resources });
  const invitation = store.invite("test-administrator", "new-seller@onesa.test");
  const access = "/access?product=pasofi&role=agent";
  const start = "/register?" + new URLSearchParams({ invite: invitation, return: access });
  const callback = async (email, email_verified) => {
    const challenge = await call(start);
    const state = new URL(challenge.headers.get("location")).searchParams.get("state");
    const cookie = challenge.headers.getSetCookie()[0].split(";")[0];
    setRedeem(async () => ({ iss: env.issuer, sub: "oidc|new-seller", email, email_verified }));
    return call("/callback?code=controlled&state=" + state, "GET", undefined, { cookie });
  };
  const unverified = await callback("new-seller@onesa.test", false);
  assert.match(await unverified.text(), new RegExp("invite=" + invitation));
  assert.equal(store.lookup(env.issuer, "oidc|new-seller"), undefined);
  assert.equal((await callback("wrong-address@onesa.test", true)).status, 409);
  assert.equal(store.lookup(env.issuer, "oidc|new-seller"), undefined);

  const accepted = await callback("new-seller@onesa.test", true);
  assert.equal(accepted.headers.get("location"), access);
  const seller = store.lookup(env.issuer, "oidc|new-seller");
  assert.equal(store.staffRequest(seller.id), "pending");
  assert.notEqual(store.activeGrant(seller.id, "pasofi")?.role, "agent");
  assert.equal(store.one("SELECT 1 FROM invites WHERE hash=?", digest(invitation)), undefined);
});
