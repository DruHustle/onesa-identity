import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

const source = readFileSync(new URL("../auth0/post-login.cjs", import.meta.url), "utf8");
const variants = [["repository", source]];
const beforePath = process.env.INFRASTRUCTURE_DIRECT_LIVE_POLICY_BEFORE;
const candidatePath = process.env.INFRASTRUCTURE_DIRECT_LIVE_POLICY_CANDIDATE;
if (Boolean(beforePath) !== Boolean(candidatePath)) throw Error("Provide both direct live-policy source paths");
const liveBefore = beforePath && readFileSync(beforePath, "utf8");
const liveCandidate = candidatePath && readFileSync(candidatePath, "utf8");
if (liveCandidate) variants.push(["live candidate", liveCandidate]);

const ns = "https://onesa.eu/claims/";
const clientId = "onesa-intranet-confidential-client";
const accountId = "rJDO4bCpQpsJpcIhjMrniqobc5ELEup3";
const callback = "https://it-infrastructure.onesa.eu/auth/callback";
const audience = "https://api.portal.onesa.test";
const userinfo = "https://onesa.eu.auth0.com/userinfo";
const allowed = {
  user_id: "c9228273-0b80-4fa9-bdbd-41abf2d14f26", product: "portal", roles: ["administrator"], require_mfa: true, infrastructure_grant: "assigned",
};
const timestamp = Date.now();
const json = value => JSON.parse(JSON.stringify(value));

function eventFixture() {
  return {
    client: { client_id: clientId },
    connection: { strategy: "auth0", name: "Username-Password-Authentication" },
    user: { user_id: "auth0|infrastructure-test", email: "fixture@onesa.test", email_verified: true },
    authentication: { methods: [] },
    transaction: { protocol: "oidc-basic-profile", redirect_uri: callback, prompt: [], acr_values: [] },
    request: { query: {}, body: {} },
    resource_server: { identifier: userinfo },
    secrets: {
      POLICY_ORIGIN: "https://account.onesa.test",
      POLICY_URL: "https://account.onesa.test/internal/decision",
      POLICY_KEY: "fixture-secret",
      ACCOUNT_CLIENT_ID: accountId,
      INFRASTRUCTURE_DIRECT_CLIENT_ID: clientId,
      INFRASTRUCTURE_DIRECT_CALLBACK: callback,
      INFRASTRUCTURE_DIRECT_AUDIENCE: audience,
      INFRASTRUCTURE_DIRECT_USERINFO_RESOURCE: userinfo,
    },
  };
}

async function execute(code, event, { decision = allowed, response, continuing = false, noIdToken = false } = {}) {
  const result = { denials: [], idClaims: {}, accessClaims: {}, redirects: [], requests: [], mfa: [] };
  const api = {
    access: { deny: value => result.denials.push(value) },
    idToken: { setCustomClaim: (key, value) => { result.idClaims[key] = value; } },
    accessToken: { setCustomClaim: (key, value) => { result.accessClaims[key] = value; } },
    redirect: { canRedirect: () => true, sendUserTo: (url, options) => result.redirects.push({ url, options }) },
    authentication: {
      challengeWithAny: value => result.mfa.push(value),
      enrollWithAny: value => result.mfa.push(value),
    },
  };
  if (noIdToken) delete api.idToken;
  const exports = {};
  runInNewContext(code, { exports, URL, AbortSignal, Date, fetch: async (url, init) => {
    result.requests.push({ url: String(url), method: init.method, redirect: init.redirect,
      body: JSON.parse(init.body), authorization: init.headers.authorization });
    return response ? response(url, init) : Response.json(decision);
  } });
  await exports[continuing ? "onContinuePostLogin" : "onExecutePostLogin"](event, api);
  return json(result);
}

function assertDenied(result, requests = 0) {
  assert.equal(result.denials.length, 1);
  assert.equal(result.requests.length, requests);
  assert.deepEqual(result.idClaims, {});
  assert.deepEqual(result.accessClaims, {});
  assert.deepEqual(result.mfa, []);
  assert.deepEqual(result.redirects, []);
}

for (const [label, code] of variants) {
  test(label + ": direct database sign-in accepts only a live Portal administrator or owner without MFA", async () => {
    for (const role of ["administrator", "owner"]) {
      const result = await execute(code, eventFixture(), { decision: { ...allowed, roles: [role] } });
      assert.deepEqual(result.denials, []);
      assert.deepEqual(result.idClaims, { [ns + "infrastructure_role"]: role, [ns + "infrastructure_grant"]: "assigned" });
      assert.deepEqual(result.accessClaims, {});
      assert.deepEqual(result.redirects, []);
      assert.deepEqual(result.mfa, []);
      assert.deepEqual(result.requests, [{
        url: "https://account.onesa.test/internal/decision", method: "POST", redirect: "error",
        body: { subject: "auth0|infrastructure-test", audience, client: clientId, authenticationIntent: "infrastructure-admin" },
        authorization: "Bearer fixture-secret",
      }]);
    }
  });

  test(label + ": a database SSO session can be reused but never gains fabricated MFA or product API claims", async () => {
    for (const methods of [[], [{ name: "pwd", timestamp: new Date(timestamp).toISOString() }],
      [{ name: "mfa", timestamp: new Date(timestamp).toISOString() }]]) {
      const event = eventFixture();
      event.authentication.methods = methods;
      const result = await execute(code, event);
      assert.deepEqual(result.idClaims, { [ns + "infrastructure_role"]: "administrator", [ns + "infrastructure_grant"]: "assigned" });
      assert.deepEqual(result.accessClaims, {});
      assert.deepEqual(result.mfa, []);
      assert.deepEqual(result.redirects, []);
    }
  });

  test(label + ": verified external email is accepted only with an assigned Onesa administrator grant", async () => {
    const event = eventFixture();
    event.user.email = "synthetic-approved@yahoo.com";
    assert.equal((await execute(code, event)).idClaims[ns + "infrastructure_grant"], "assigned");
    for (const email of ["synthetic-customer@yahoo.com", "synthetic-customer@onesa.eu"]) {
      event.user.email = email;
      assertDenied(await execute(code, event, {decision: {...allowed, roles: ["viewer"]}}), 1);
    }
  });

  test(label + ": only the configured native UserInfo profile resource or an absent resource is accepted", async () => {
    for (const identifier of [undefined, userinfo]) {
      const event = eventFixture();
      if (identifier) event.resource_server = { identifier };
      else delete event.resource_server;
      const result = await execute(code, event);
      assert.deepEqual(result.denials, []);
      assert.equal(result.idClaims[ns + "infrastructure_role"], "administrator");
    }
    for (const identifier of [audience, "https://other.eu.auth0.com/userinfo", "https://auth.onesa.eu/userinfo",
      userinfo + "/", userinfo + "?audience=" + audience, userinfo + "#profile"]) {
      const event = eventFixture();
      event.resource_server.identifier = identifier;
      assertDenied(await execute(code, event));
    }
    const unbound = eventFixture();
    delete unbound.secrets.INFRASTRUCTURE_DIRECT_USERINFO_RESOURCE;
    assertDenied(await execute(code, unbound));
    delete unbound.resource_server;
    assert.equal((await execute(code, unbound)).idClaims[ns + "infrastructure_role"], "administrator");
  });

  test(label + ": every explicit audience is refused even if empty or equal to the profile resource", async () => {
    for (const part of ["query", "body"]) {
      for (const value of ["", null, audience, userinfo]) {
        const event = eventFixture();
        event.request[part].audience = value;
        assertDenied(await execute(code, event));
      }
    }
  });

  test(label + ": callbacks cannot be broadened by changing both the setting and incoming transaction", async () => {
    for (const target of [
      "http://it-infrastructure.onesa.eu/auth/callback", "https://evil.test/auth/callback",
      "https://it-infrastructure.onesa.eu.evil.test/auth/callback", callback + "/", callback + "?x=1",
      callback + "#x", "https://it-infrastructure.onesa.eu:444/auth/callback",
      "https://user:password@it-infrastructure.onesa.eu/auth/callback",
      "https://andrewgotora.cloudflareaccess.com/cdn-cgi/access/callback",
    ]) {
      const event = eventFixture();
      event.secrets.INFRASTRUCTURE_DIRECT_CALLBACK = event.transaction.redirect_uri = target;
      assertDenied(await execute(code, event));
    }
  });

  test(label + ": the exact trusted transaction callback and registered client select this branch", async () => {
    for (const change of [
      event => { event.client.client_id = "other-registered-client"; },
      event => { event.transaction.redirect_uri = "https://portal.onesa.test/callback"; },
      event => { delete event.transaction.redirect_uri; event.request.query.redirect_uri = callback; },
    ]) {
      const event = eventFixture();
      change(event);
      const result = await execute(code, event);
      assert.equal(result.idClaims[ns + "infrastructure_role"], undefined);
    }
  });

  test(label + ": incomplete direct bindings cannot enable role issuance", async () => {
    for (const key of ["INFRASTRUCTURE_DIRECT_CLIENT_ID", "INFRASTRUCTURE_DIRECT_CALLBACK", "INFRASTRUCTURE_DIRECT_AUDIENCE"]) {
      const event = eventFixture();
      delete event.secrets[key];
      const result = await execute(code, event);
      assert.equal(result.idClaims[ns + "infrastructure_role"], undefined);
    }
  });

  test(label + ": malformed settings fail before any policy credential is transmitted", async () => {
    for (const [key, value] of [
      ["INFRASTRUCTURE_DIRECT_AUDIENCE", "http://api.portal.onesa.test"],
      ["INFRASTRUCTURE_DIRECT_AUDIENCE", audience + "/path"],
      ["INFRASTRUCTURE_DIRECT_AUDIENCE", "https://user:password@api.portal.onesa.test"],
      ["INFRASTRUCTURE_DIRECT_USERINFO_RESOURCE", "https://auth.onesa.eu/userinfo"],
      ["INFRASTRUCTURE_DIRECT_USERINFO_RESOURCE", "https://onesa.eu.auth0.com.evil.test/userinfo"],
      ["INFRASTRUCTURE_DIRECT_USERINFO_RESOURCE", userinfo + "?x=1"],
      ["INFRASTRUCTURE_DIRECT_USERINFO_RESOURCE", "https://onesa.eu.auth0.com:444/userinfo"],
      ["POLICY_ORIGIN", "http://account.onesa.test"],
      ["POLICY_ORIGIN", "https://account.onesa.test/extra"],
      ["POLICY_URL", "https://other.test/internal/decision"],
      ["POLICY_URL", "https://account.onesa.test/internal/decision?x=1"],
      ["POLICY_KEY", ""],
    ]) {
      const event = eventFixture();
      event.secrets[key] = value;
      assertDenied(await execute(code, event));
    }
    const shortClient = eventFixture();
    shortClient.client.client_id = shortClient.secrets.INFRASTRUCTURE_DIRECT_CLIENT_ID = "short";
    assertDenied(await execute(code, shortClient));
  });

  test(label + ": unverified users, social connections and noninteractive flows are denied", async () => {
    for (const change of [
      event => { event.user.email_verified = false; },
      event => { delete event.user.email; },
      event => { event.user.email = "admin"; },
      event => { event.user.user_id = "google-oauth2|synthetic"; },
      event => { event.connection.name = "Other-database"; },
      event => { delete event.user; },
      event => { event.user.user_id = ""; },
      event => { event.user.user_id = "x".repeat(513); },
      event => { event.connection.strategy = "google-oauth2"; },
      event => { delete event.connection; },
      event => { event.transaction.protocol = "oauth2-refresh-token"; },
      event => { event.transaction.protocol = "oauth2-resource-owner"; },
    ]) {
      const event = eventFixture();
      change(event);
      assertDenied(await execute(code, event));
    }
    assertDenied(await execute(code, eventFixture(), { continuing: true }));
    assertDenied(await execute(code, eventFixture(), { noIdToken: true }));
  });

  test(label + ": no self-service, wrong-product, missing or ambiguous role decision grants access", async () => {
    for (const decision of [null, {}, { selfservice: true }, { ...allowed, selfservice: true },
      { ...allowed, user_id: "" }, { ...allowed, product: "pasofi" }, { ...allowed, infrastructure_grant: undefined },
      { ...allowed, roles: [] }, { ...allowed, roles: ["viewer"] }, { ...allowed, roles: ["editor"] },
      { ...allowed, roles: ["administrator", "owner"] }, { ...allowed, roles: "administrator" }]) {
      assertDenied(await execute(code, eventFixture(), { decision }), 1);
    }
  });

  test(label + ": authorization failure, revocation, invalid JSON and outage all fail closed", async () => {
    for (const response of [
      () => new Response(null, { status: 403 }),
      () => new Response(null, { status: 503 }),
      () => new Response("not-json", { status: 200 }),
      () => { throw Error("policy timeout"); },
    ]) assertDenied(await execute(code, eventFixture(), { response }), 1);
  });
}

if (liveCandidate) {
  test("the captured live Action changes only in its direct infrastructure helper", () => {
    const begin = "// BEGIN DIRECT INFRASTRUCTURE ROLE\n";
    const end = "// END DIRECT INFRASTRUCTURE ROLE\n";
    const helper = code => {
      assert.equal(code.split(begin).length, 2);
      assert.equal(code.split(end).length, 2);
      return begin + code.split(begin)[1].split(end)[0] + end;
    };
    assert.equal(liveCandidate, liveBefore.replace(helper(liveBefore), helper(source)));
  });

  test("direct live patch leaves Cloudflare, Account, Portal MFA and PasoFi decisions unchanged", async () => {
    const scenarios = [
      { change: event => {
        event.client.client_id = accountId;
        event.transaction.redirect_uri = "https://account.onesa.test/callback";
        delete event.resource_server;
      }, decision: { selfservice: true } },
      { change: event => {
        event.transaction.redirect_uri = "https://portal.onesa.test/callback";
        event.resource_server.identifier = audience;
        event.request.query.audience = audience;
        event.authentication.methods = [{ name: "mfa", timestamp: new Date(timestamp).toISOString() }];
      } },
      { change: event => {
        event.transaction.redirect_uri = "https://portal.onesa.test/callback";
        event.resource_server.identifier = audience;
        event.request.query.audience = audience;
      } },
      { change: event => {
        event.transaction.redirect_uri = "https://onesatest.cloudflareaccess.com/cdn-cgi/access/callback";
        event.secrets.CLOUDFLARE_INFRASTRUCTURE_CLIENT_ID = clientId;
        event.secrets.CLOUDFLARE_INFRASTRUCTURE_CALLBACK = event.transaction.redirect_uri;
        event.secrets.CLOUDFLARE_INFRASTRUCTURE_AUDIENCE = audience;
        event.secrets.CLOUDFLARE_INFRASTRUCTURE_USERINFO_RESOURCE = userinfo;
      } },
      { change: event => {
        event.client.client_id = "pasofi-web";
        event.transaction.redirect_uri = "https://pasofi.onesa.test/callback";
        event.resource_server.identifier = "https://api.pasofi.onesa.test";
        event.transaction.acr_values = ["urn:onesa:authentication:pasofi-customer"];
      }, decision: { ...allowed, product: "pasofi" } },
      { change: event => {
        event.client.client_id = "pasofi-web";
        event.transaction.redirect_uri = "https://pasofi.onesa.test/callback";
        event.resource_server.identifier = "https://api.pasofi.onesa.test";
        event.authentication.methods = [{ name: "pwd", timestamp: new Date(timestamp).toISOString() }];
      }, response: url => Response.json(String(url).endsWith("/start")
        ? { ticket: "T".repeat(43) } : { ...allowed, product: "pasofi" }) },
      { change: event => {
        event.client.client_id = "pasofi-web";
        event.transaction.protocol = "oauth2-refresh-token";
        delete event.transaction.redirect_uri;
        event.resource_server.identifier = "https://api.pasofi.onesa.test";
      }, decision: { ...allowed, product: "pasofi" } },
      { change: event => {
        event.client.client_id = "pasofi-web";
        event.transaction.redirect_uri = "https://pasofi.onesa.test/callback";
        event.user.email_verified = false;
        event.authentication.methods = [{ name: "pwd", timestamp: new Date(timestamp).toISOString() }];
      } },
    ];
    for (const { change, ...options } of scenarios) {
      const event = eventFixture();
      change(event);
      assert.deepEqual(await execute(liveCandidate, event, options), await execute(liveBefore, event, options));
    }
  });
}
