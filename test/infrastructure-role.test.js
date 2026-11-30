import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

const source = readFileSync(new URL("../auth0/post-login.cjs", import.meta.url), "utf8");
const variants = [["repository", source]];
const beforePath = process.env.INFRASTRUCTURE_LIVE_POLICY_BEFORE;
const candidatePath = process.env.INFRASTRUCTURE_LIVE_POLICY_CANDIDATE;
if (Boolean(beforePath) !== Boolean(candidatePath)) throw Error("Provide both live-policy source paths");
const liveBefore = beforePath && readFileSync(beforePath, "utf8");
const liveCandidate = candidatePath && readFileSync(candidatePath, "utf8");
if (liveCandidate) variants.push(["live candidate", liveCandidate]);

const ns = "https://onesa.eu/claims/";
const clientId = "onesa-intranet-confidential-client";
const accountId = "rJDO4bCpQpsJpcIhjMrniqobc5ELEup3";
const callback = "https://onesatest.cloudflareaccess.com/cdn-cgi/access/callback";
const audience = "https://api.portal.onesa.test";
const userinfoResource = "https://onesa.eu.auth0.com/userinfo";
const allowed = {
  user_id: "c9228273-0b80-4fa9-bdbd-41abf2d14f26", product: "portal", roles: ["administrator"], require_mfa: true,
};
const timestamp = Date.now();
const json = value => JSON.parse(JSON.stringify(value));

function eventFixture() {
  return {
    client: { client_id: clientId },
    user: { user_id: "auth0|infrastructure-test", email: "fixture@onesa.test", email_verified: true },
    authentication: { methods: [] },
    transaction: { protocol: "oidc-basic-profile", redirect_uri: callback, prompt: [], acr_values: [] },
    request: { query: {} },
    secrets: {
      POLICY_ORIGIN: "https://account.onesa.test",
      POLICY_URL: "https://account.onesa.test/internal/decision",
      POLICY_KEY: "fixture-secret",
      ACCOUNT_CLIENT_ID: accountId,
      CLOUDFLARE_INFRASTRUCTURE_CLIENT_ID: clientId,
      CLOUDFLARE_INFRASTRUCTURE_CALLBACK: callback,
      CLOUDFLARE_INFRASTRUCTURE_AUDIENCE: audience,
    },
  };
}

async function execute(code, event, { decision = allowed, response, continuing = false } = {}) {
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
  const exports = {};
  runInNewContext(code, { exports, URL, AbortSignal, Date, fetch: async (url, init) => {
    result.requests.push({ url: String(url), method: init.method, redirect: init.redirect,
      body: JSON.parse(init.body), authorization: init.headers.authorization });
    return response ? response(url, init) : Response.json(decision);
  } });
  await exports[continuing ? "onContinuePostLogin" : "onExecutePostLogin"](event, api);
  return json(result);
}

for (const [label, code] of variants) {
  test(label + ": exact Cloudflare callback emits only the live Portal role, without an MFA assertion", async () => {
    for (const role of ["administrator", "owner"]) {
      const result = await execute(code, eventFixture(), { decision: { ...allowed, roles: [role] } });
      assert.deepEqual(result.denials, []);
      assert.deepEqual(result.idClaims, { [ns + "infrastructure_role"]: role });
      assert.deepEqual(result.accessClaims, {});
      assert.deepEqual(result.redirects, []);
      assert.deepEqual(result.mfa, []);
      assert.deepEqual(result.requests, [{
        url: "https://account.onesa.test/internal/decision", method: "POST", redirect: "error",
        body: { subject: "auth0|infrastructure-test", audience, client: clientId },
        authorization: "Bearer fixture-secret",
      }]);
    }
  });

  test(label + ": no provider MFA timestamp, normal role or legacy infrastructure claim leaks into this branch", async () => {
    const event = eventFixture();
    event.authentication.methods = [{ name: "mfa", timestamp: new Date(timestamp).toISOString() }];
    const result = await execute(code, event);
    assert.deepEqual(result.idClaims, { [ns + "infrastructure_role"]: "administrator" });
    assert.deepEqual(result.accessClaims, {});
    assert.equal(result.idClaims[ns + "infrastructure_admin"], undefined);
    assert.equal(result.idClaims[ns + "mfa_time"], undefined);
  });

  test(label + ": Auth0's configured default UserInfo resource permits only the role-only callback", async () => {
    for (const identifier of [undefined, userinfoResource]) {
      const event = eventFixture();
      event.secrets.CLOUDFLARE_INFRASTRUCTURE_USERINFO_RESOURCE = userinfoResource;
      if (identifier) event.resource_server = { identifier };
      const result = await execute(code, event);
      assert.deepEqual(result.denials, []);
      assert.deepEqual(result.idClaims, { [ns + "infrastructure_role"]: "administrator" });
      assert.deepEqual(result.accessClaims, {});
      assert.deepEqual(result.mfa, []);
      assert.deepEqual(result.redirects, []);
      assert.equal(result.requests.length, 1);
      assert.deepEqual(result.requests[0].body, {
        subject: "auth0|infrastructure-test", audience, client: clientId,
      });
    }
  });

  test(label + ": UserInfo must be explicitly configured and cannot admit a different API resource", async () => {
    const unconfigured = eventFixture();
    unconfigured.resource_server = { identifier: userinfoResource };
    const off = await execute(code, unconfigured);
    assert.equal(off.denials.length, 1);
    assert.deepEqual(off.requests, []);
    assert.deepEqual(off.idClaims, {});
    for (const identifier of [
      audience,
      "https://api.other.onesa.test",
      "https://other-tenant.eu.auth0.com/userinfo",
      "https://auth.onesa.eu/userinfo",
      userinfoResource + "/",
      userinfoResource + "?audience=portal",
    ]) {
      const event = eventFixture();
      event.secrets.CLOUDFLARE_INFRASTRUCTURE_USERINFO_RESOURCE = userinfoResource;
      event.resource_server = { identifier };
      const result = await execute(code, event);
      assert.equal(result.denials.length, 1);
      assert.deepEqual(result.requests, []);
      assert.deepEqual(result.idClaims, {});
      assert.deepEqual(result.accessClaims, {});
    }
  });

  test(label + ": the allowed default UserInfo resource never permits an explicit query or body audience", async () => {
    for (const input of ["query", "body"]) {
      for (const explicitAudience of [userinfoResource, audience, "", null]) {
        const event = eventFixture();
        event.secrets.CLOUDFLARE_INFRASTRUCTURE_USERINFO_RESOURCE = userinfoResource;
        event.resource_server = { identifier: userinfoResource };
        event.request[input] = { audience: explicitAudience };
        const result = await execute(code, event);
        assert.equal(result.denials.length, 1);
        assert.deepEqual(result.requests, []);
        assert.deepEqual(result.idClaims, {});
        assert.deepEqual(result.accessClaims, {});
      }
    }
  });

  test(label + ": the optional UserInfo binding requires an exact canonical native Auth0 profile URL", async () => {
    for (const value of [
      null, "", "not-a-url",
      userinfoResource.replace("https:", "http:"),
      userinfoResource.replace("https://", "https://user:password@"),
      userinfoResource.replace(".com/", ".com:443/"),
      userinfoResource.replace(".com/", ".com:8443/"),
      userinfoResource.replace(".com/", ".com.evil.test/"),
      userinfoResource.replace(".com/", ".com./"),
      userinfoResource.replace("onesa.", "ONESA."),
      "https://auth.onesa.eu/userinfo",
      "https://auth0.com/userinfo",
      "https://api.portal.onesa.test/userinfo",
      userinfoResource + "/",
      userinfoResource + "?extra=1",
      userinfoResource + "#profile",
      userinfoResource.replace("/userinfo", "/%75serinfo"),
      userinfoResource.replace("/userinfo", "/v2/userinfo"),
    ]) {
      const event = eventFixture();
      event.secrets.CLOUDFLARE_INFRASTRUCTURE_USERINFO_RESOURCE = value;
      event.resource_server = { identifier: value };
      const result = await execute(code, event);
      assert.equal(result.denials.length, 1);
      assert.deepEqual(result.requests, []);
      assert.deepEqual(result.idClaims, {});
      assert.deepEqual(result.accessClaims, {});
    }
  });

  test(label + ": wrong client or any nonexact callback stays outside the role branch", async () => {
    for (const change of [
      event => { event.client.client_id = accountId; },
      event => { event.client.client_id = "another-registered-portal-client"; },
      event => { delete event.client; },
      event => { event.transaction.redirect_uri = "https://portal.onesa.test/callback"; },
      event => { delete event.transaction.redirect_uri; },
      event => { event.transaction.redirect_uri = callback + "/"; },
      event => { event.transaction.redirect_uri = callback + "?next=admin"; },
      event => { event.transaction.redirect_uri = callback + "#admin"; },
      event => { event.transaction.redirect_uri = callback.replace("onesatest", "otherteam"); },
      event => { event.transaction.redirect_uri = callback.replace("/callback", "/%63allback"); },
    ]) {
      const event = eventFixture();
      change(event);
      event.request.query.redirect_uri = callback;
      const result = await execute(code, event, { decision: { selfservice: true } });
      assert.equal(result.idClaims[ns + "infrastructure_role"], undefined);
      assert.equal(result.idClaims[ns + "infrastructure_admin"], undefined);
    }
  });

  test(label + ": missing configuration cannot authorize infrastructure", async () => {
    for (const key of ["CLOUDFLARE_INFRASTRUCTURE_CLIENT_ID", "CLOUDFLARE_INFRASTRUCTURE_CALLBACK",
      "CLOUDFLARE_INFRASTRUCTURE_AUDIENCE"]) {
      const event = eventFixture();
      delete event.secrets[key];
      event.secrets.CLOUDFLARE_INFRASTRUCTURE_USERINFO_RESOURCE = userinfoResource;
      event.resource_server = { identifier: userinfoResource };
      const result = await execute(code, event, { decision: { selfservice: true } });
      assert.equal(result.idClaims[ns + "infrastructure_role"], undefined);
      assert.deepEqual(result.accessClaims, {});
    }
  });

  test(label + ": protocol, verified subject and absence of an API audience are mandatory", async () => {
    for (const change of [
      event => { event.user.email_verified = false; },
      event => { event.user.email_verified = "true"; },
      event => { delete event.user.user_id; },
      event => { event.user.user_id = ""; },
      event => { event.user.user_id = "x".repeat(513); },
      event => { event.transaction.protocol = "oauth2-refresh-token"; },
      event => { event.transaction.protocol = "oidc-implicit-profile"; },
      event => { event.transaction.protocol = "oauth2-password"; },
      event => { event.resource_server = { identifier: audience }; },
      event => { event.resource_server = { identifier: "https://auth.onesa.test/userinfo" }; },
      event => { event.request.query.audience = audience; },
      event => { event.request.query.audience = ""; },
      event => { event.request.body = { audience }; },
    ]) {
      const event = eventFixture();
      change(event);
      const result = await execute(code, event);
      assert.equal(result.denials.length, 1);
      assert.deepEqual(result.idClaims, {});
      assert.deepEqual(result.accessClaims, {});
      assert.deepEqual(result.requests, []);
    }
    const continued = await execute(code, eventFixture(), { continuing: true });
    assert.equal(continued.denials.length, 1);
    assert.deepEqual(continued.requests, []);
    assert.deepEqual(continued.idClaims, {});
  });

  test(label + ": malformed bindings and credential destinations fail before network access", async () => {
    for (const change of [
      event => { event.secrets.CLOUDFLARE_INFRASTRUCTURE_CLIENT_ID = event.client.client_id = "short"; },
      event => { event.secrets.CLOUDFLARE_INFRASTRUCTURE_CALLBACK = event.transaction.redirect_uri = callback.replace("https:", "http:"); },
      event => { event.secrets.CLOUDFLARE_INFRASTRUCTURE_CALLBACK = event.transaction.redirect_uri = callback + "?extra=1"; },
      event => { event.secrets.CLOUDFLARE_INFRASTRUCTURE_CALLBACK = event.transaction.redirect_uri = callback.replace(".com/", ".com.evil.test/"); },
      event => { event.secrets.CLOUDFLARE_INFRASTRUCTURE_CALLBACK = event.transaction.redirect_uri = callback.replace("https://", "https://user:password@"); },
      event => { event.secrets.CLOUDFLARE_INFRASTRUCTURE_AUDIENCE = audience + "/path"; },
      event => { event.secrets.CLOUDFLARE_INFRASTRUCTURE_AUDIENCE = "http://api.portal.onesa.test"; },
      event => { event.secrets.POLICY_URL = "https://evil.test/internal/decision"; },
      event => { event.secrets.POLICY_URL += "?leak=1"; },
      event => { event.secrets.POLICY_ORIGIN += "/other"; },
      event => { delete event.secrets.POLICY_KEY; },
    ]) {
      const event = eventFixture();
      change(event);
      const result = await execute(code, event);
      assert.equal(result.denials.length, 1);
      assert.deepEqual(result.requests, []);
      assert.deepEqual(result.idClaims, {});
      assert.deepEqual(result.accessClaims, {});
    }
  });

  test(label + ": revoked, pending, unrelated and malformed decisions cannot produce a role", async () => {
    for (const decision of [
      null, {}, { selfservice: true }, { ...allowed, selfservice: true },
      { ...allowed, user_id: null }, { ...allowed, user_id: 123 }, { ...allowed, user_id: "" },
      { ...allowed, roles: ["viewer"] }, { ...allowed, roles: ["editor"] }, { ...allowed, roles: ["admin"] },
      { ...allowed, roles: ["administrator", "owner"] }, { ...allowed, roles: "administrator" },
      { ...allowed, product: "identity" }, { ...allowed, product: "internal-documents" },
    ]) {
      const result = await execute(code, eventFixture(), { decision });
      assert.equal(result.denials.length, 1);
      assert.deepEqual(result.idClaims, {});
      assert.deepEqual(result.accessClaims, {});
    }
    for (const status of [401, 403, 404, 500, 503]) {
      const result = await execute(code, eventFixture(), { response: () => new Response(null, { status }) });
      assert.equal(result.denials.length, 1);
      assert.deepEqual(result.idClaims, {});
      assert.deepEqual(result.accessClaims, {});
    }
  });

  test(label + ": every callback rechecks the grant and fails closed on dependency failure", async () => {
    const valid = await execute(code, eventFixture());
    assert.equal(valid.idClaims[ns + "infrastructure_role"], "administrator");
    for (const response of [
      () => new Response(null, { status: 403 }),
      () => new Response("not-json", { status: 200 }),
      () => { throw Error("policy timeout"); },
    ]) {
      const revoked = await execute(code, eventFixture(), { response });
      assert.equal(revoked.denials.length, 1);
      assert.equal(revoked.requests.length, 1);
      assert.deepEqual(revoked.idClaims, {});
      assert.deepEqual(revoked.accessClaims, {});
    }
  });
}

if (liveCandidate) {
  test("live repair preserves the complete captured Action except the isolated helper and one entry hook", () => {
    const begin = "// BEGIN CLOUDFLARE INFRASTRUCTURE ROLE\n";
    const end = "// END CLOUDFLARE INFRASTRUCTURE ROLE\n";
    const helper = begin + source.split(begin)[1].split(end)[0] + end;
    const hook = "  if (await applyCloudflareInfrastructureRole(event, api, continuing)) return;\n";
    assert.ok(liveCandidate.startsWith(helper));
    assert.equal(liveCandidate.slice(helper.length).replace(hook, ""), liveBefore);
  });

  test("live repair leaves ordinary Account, Portal, PasoFi and verification behavior unchanged", async () => {
    const scenarios = [
      { change: event => {
        event.client.client_id = accountId;
        event.transaction.redirect_uri = "https://account.onesa.test/callback";
      }, decision: { selfservice: true } },
      { change: event => {
        event.transaction.redirect_uri = "https://portal.onesa.test/callback";
        event.resource_server = { identifier: audience };
        event.request.query.audience = audience;
        event.authentication.methods = [{ name: "mfa", timestamp: new Date(timestamp).toISOString() }];
      }, decision: allowed },
      { change: event => {
        event.transaction.redirect_uri = "https://portal.onesa.test/callback";
        event.resource_server = { identifier: audience };
        event.request.query.audience = audience;
      }, decision: allowed },
      { change: event => {
        event.client.client_id = "pasofi-web";
        event.transaction.redirect_uri = "https://pasofi.onesa.test/callback";
        event.resource_server = { identifier: "https://api.pasofi.onesa.test" };
        event.transaction.acr_values = ["urn:onesa:authentication:pasofi-customer"];
      }, decision: { ...allowed, product: "pasofi" } },
      { change: event => {
        event.client.client_id = "pasofi-web";
        event.transaction.redirect_uri = "https://pasofi.onesa.test/callback";
        event.resource_server = { identifier: "https://api.pasofi.onesa.test" };
        event.authentication.methods = [{ name: "pwd", timestamp: new Date(timestamp).toISOString() }];
      }, response: url => Response.json(String(url).endsWith("/start")
        ? { ticket: "T".repeat(43) } : { ...allowed, product: "pasofi" }) },
      { change: event => {
        event.client.client_id = "pasofi-web";
        event.transaction.redirect_uri = "https://pasofi.onesa.test/callback";
        event.resource_server = { identifier: "https://api.pasofi.onesa.test" };
        event.request.query.state = "bound-pasofi-auth0-state-12345";
      }, continuing: true, response: url => Response.json(String(url).endsWith("/finish")
        ? { mfaTime: Math.floor(timestamp / 1000) } : { ...allowed, product: "pasofi" }) },
      { change: event => {
        event.client.client_id = "pasofi-web";
        event.transaction.protocol = "oauth2-refresh-token";
        delete event.transaction.redirect_uri;
        event.resource_server = { identifier: "https://api.pasofi.onesa.test" };
      }, decision: { ...allowed, product: "pasofi" } },
      { change: event => {
        event.client.client_id = "pasofi-web";
        event.transaction.redirect_uri = "https://pasofi.onesa.test/callback";
        event.user.email_verified = false;
        event.connection = { strategy: "auth0" };
        event.authentication.methods = [{ name: "pwd", timestamp: new Date(timestamp).toISOString() }];
      } },
    ];
    for (const { change, ...options } of scenarios) {
      const event = eventFixture();
      change(event);
      const original = await execute(liveBefore, event, options);
      const candidate = await execute(liveCandidate, event, options);
      assert.deepEqual(candidate, original);
    }
  });
}
