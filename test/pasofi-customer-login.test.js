import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { createHash } from "node:crypto";

// The live tenant Action can differ from this repository; set
// PASOFI_CUSTOMER_LIVE_POLICY_CANDIDATE to the exact code about to be deployed
// to run the same checks against it.
const source = readFileSync(new URL("../auth0/post-login.cjs", import.meta.url), "utf8");
const registration = readFileSync(new URL("../auth0/pre-registration.cjs", import.meta.url), "utf8");
const variants = [["repository", source]];
if (process.env.PASOFI_CUSTOMER_LIVE_POLICY_CANDIDATE)
  variants.push(["live candidate", readFileSync(process.env.PASOFI_CUSTOMER_LIVE_POLICY_CANDIDATE, "utf8")]);

const ns = "https://onesa.eu/claims/";
const acr = "urn:onesa:authentication:pasofi-customer";
const client = "PasoFiCustomerApp000000000000001";
const audience = "https://api.pasofi.test";
const web = "https://pasofi.test/onesa-callback.html";
const app = "com.onesa.pasofi.identity://login/callback";
const settings = {
  POLICY_ORIGIN: "https://account.onesa.test",
  POLICY_URL: "https://account.onesa.test/internal/decision",
  POLICY_KEY: "fixture-secret",
  ACCOUNT_CLIENT_ID: "AccountClient0000000000000000001",
  PASOFI_CUSTOMER_CONNECTION: "pasofi-customers",
  PASOFI_CUSTOMER_CLIENTS: client,
  PASOFI_CUSTOMER_AUDIENCE: audience,
  PASOFI_CUSTOMER_CALLBACKS: web + ", " + app,
};
const json = (value) => JSON.parse(JSON.stringify(value));
// The tenant's real values, which the Actions carry in code.
const productionCallbacks = [
  "https://pasofi.mobile.onesa.eu/onesa-callback.html",
  "https://hotspot.pasofi.mobile.onesa.eu/onesa-callback.html",
  "https://pasofi.mobile.onesa.eu/native/onesa-callback.html",
  "com.onesa.pasofi.identity://login/callback",
];
const production = {
  client: { client_id: "X5RLaFllkhATu8iAWBsNJTw2a7cSIk0u" },
  resource_server: { identifier: "https://api.pasofi.mobile.onesa.eu" },
  request: { query: { audience: "https://api.pasofi.mobile.onesa.eu" } },
};
const onesaOnly = Object.fromEntries(Object.entries(settings).filter(([key]) => !key.startsWith("PASOFI_")));

// Mirrors the Action's derivation so the expected ID is computed independently.
function expectedId(userId) {
  const digest = createHash("sha256").update("onesa:pasofi-customer-login:v1\0" + userId).digest();
  digest[6] = (digest[6] & 0x0f) | 0x80;
  digest[8] = (digest[8] & 0x3f) | 0x80;
  const hex = digest.subarray(0, 16).toString("hex");
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
}

function login(overrides = {}) {
  const event = {
    client: { client_id: client },
    connection: { name: "pasofi-customers", strategy: "auth0" },
    resource_server: { identifier: audience },
    user: { user_id: "auth0|6750aa11bb22cc33dd44ee55", email: "customer@example.test", email_verified: true },
    authentication: { methods: [{ name: "pwd", timestamp: new Date().toISOString() }] },
    transaction: { protocol: "oidc-basic-profile", redirect_uri: web, acr_values: [acr], prompt: [] },
    request: { query: { audience } },
    secrets: { ...settings },
  };
  for (const [key, value] of Object.entries(overrides))
    event[key] = value && typeof value === "object" && !Array.isArray(value) ? { ...event[key], ...value } : value;
  return event;
}

async function execute(code, event, { continuing = false } = {}) {
  const result = { denials: [], accessClaims: {}, idClaims: {}, requests: [], redirects: [] };
  const api = {
    access: { deny: (value) => result.denials.push(value) },
    accessToken: { setCustomClaim: (key, value) => { result.accessClaims[key] = value; } },
    idToken: { setCustomClaim: (key, value) => { result.idClaims[key] = value; } },
    redirect: { canRedirect: () => true, sendUserTo: (url) => result.redirects.push(url) },
  };
  const exports = {};
  runInNewContext(code, { exports, URL, AbortSignal, Date, crypto: globalThis.crypto, TextEncoder,
    fetch: async (url, init) => {
      result.requests.push({ url: String(url), body: JSON.parse(init.body) });
      return Response.json({ user_id: "c9228273-0b80-4fa9-bdbd-41abf2d14f26", product: "pasofi", roles: ["customer"] });
    } });
  await exports[continuing ? "onContinuePostLogin" : "onExecutePostLogin"](event, api);
  return json(result);
}

for (const [label, code] of variants) {
  test(label + ": a PasoFi login issues only a PasoFi customer token, without Onesa Identity", async () => {
    for (const redirect of [web, app]) {
      const result = await execute(code, login({ transaction: { redirect_uri: redirect } }));
      assert.deepEqual(result.denials, []);
      assert.deepEqual(result.requests, []);
      assert.deepEqual(result.idClaims, {});
      assert.deepEqual(result.accessClaims, {
        [ns + "user_id"]: expectedId("auth0|6750aa11bb22cc33dd44ee55"),
        [ns + "products"]: ["pasofi"],
        [ns + "roles"]: ["customer"],
        [ns + "realm"]: "pasofi-customer",
      });
    }
  });

  test(label + ": the customer ID is stable per login and distinct between logins", async () => {
    const first = await execute(code, login());
    const again = await execute(code, login());
    const other = await execute(code, login({ user: { user_id: "auth0|6750aa11bb22cc33dd44ee56" } }));
    const id = first.accessClaims[ns + "user_id"];
    assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    assert.equal(again.accessClaims[ns + "user_id"], id);
    assert.notEqual(other.accessClaims[ns + "user_id"], id);
  });

  test(label + ": refresh keeps a PasoFi session without an interactive request", async () => {
    const result = await execute(code, login({
      transaction: { protocol: "oauth2-refresh-token", redirect_uri: undefined, acr_values: [] }, request: { query: {} },
    }));
    assert.deepEqual(result.denials, []);
    assert.deepEqual(result.requests, []);
    assert.equal(result.accessClaims[ns + "realm"], "pasofi-customer");
    assert.deepEqual(result.accessClaims[ns + "roles"], ["customer"]);
  });

  test(label + ": an unverified PasoFi email is told to verify, with no token claims", async () => {
    const result = await execute(code, login({ user: { email_verified: false } }));
    assert.deepEqual(result.denials, ["PasoFi email verification is required."]);
    assert.deepEqual(result.accessClaims, {});
    assert.deepEqual(result.requests, []);
  });

  test(label + ": a PasoFi login from anywhere else is refused and never reaches Onesa Identity", async () => {
    const refused = [
      login({ client: { client_id: "OtherProductClient00000000000001" } }),
      login({ resource_server: { identifier: "https://api.farmer.onesa.test" } }),
      login({ resource_server: undefined }),
      login({ request: { query: { audience: "https://api.farmer.onesa.test" } } }),
      login({ transaction: { acr_values: [] } }),
      login({ transaction: { acr_values: [acr, "http://schemas.openid.net/pape/policies/2007/06/multi-factor"] } }),
      login({ transaction: { redirect_uri: "smartfarmer://onesa/callback" } }),
      login({ transaction: { protocol: "oauth2-password" } }),
      login({ user: { user_id: "google-oauth2|1234" } }),
      login({ connection: { strategy: "auth0-oidc" } }),
      login({ secrets: { PASOFI_CUSTOMER_CLIENTS: "" } }),
      login({ secrets: { PASOFI_CUSTOMER_AUDIENCE: "" } }),
    ];
    for (const event of refused) {
      const result = await execute(code, event);
      assert.deepEqual(result.denials, ["PasoFi sign-in is unavailable for this application."], JSON.stringify(event));
      assert.deepEqual(result.accessClaims, {});
      assert.deepEqual(result.requests, []);
    }
    const continued = await execute(code, login(), { continuing: true });
    assert.deepEqual(continued.denials, ["PasoFi sign-in is unavailable for this application."]);
    assert.deepEqual(continued.accessClaims, {});
  });

  test(label + ": other connections keep the existing Onesa policy", async () => {
    const shared = { connection: { name: "Username-Password-Authentication", strategy: "auth0" },
      client: { client_id: "SharedPasoFiWeb0000000000000001" } };
    const open = await execute(code, login(shared));
    assert.equal(open.requests.length, 1);
    assert.equal(open.requests[0].url, "https://account.onesa.test/internal/decision");
    assert.equal(open.accessClaims[ns + "realm"], undefined);

    const unconfigured = await execute(code, login({ ...shared, secrets: { PASOFI_CUSTOMER_CONNECTION: "" } }));
    assert.equal(unconfigured.requests.length, 1);
  });

  test(label + ": closing the shared login to PasoFi customers stops only new customer sign-ins", async () => {
    const shared = { connection: { name: "Username-Password-Authentication", strategy: "auth0" },
      client: { client_id: "SharedPasoFiWeb0000000000000001" }, secrets: { PASOFI_SHARED_CUSTOMER_LOGIN: "closed" } };
    const customer = await execute(code, login(shared));
    assert.deepEqual(customer.denials, ["PasoFi sign-in has moved. Return to PasoFi and sign in again."]);
    assert.deepEqual(customer.requests, []);
    // Staff entry and renewals on the shared login are unaffected.
    const staff = await execute(code, login({ ...shared, transaction: { acr_values: ["http://schemas.openid.net/pape/policies/2007/06/multi-factor"] } }));
    assert.equal(staff.requests.length, 1);
    const renewal = await execute(code, login({ ...shared, transaction: { protocol: "oauth2-refresh-token", acr_values: [] } }));
    assert.equal(renewal.requests.length, 1);
  });

  test(label + ": without PasoFi secrets the production settings in the code apply", async () => {
    // Only the Onesa secrets exist, as in the tenant.
    const live = (overrides = {}) => ({ ...login({ ...production, ...overrides }), secrets: { ...onesaOnly } });
    for (const redirect of productionCallbacks) {
      const result = await execute(code, live({ transaction: { redirect_uri: redirect } }));
      assert.deepEqual(result.denials, [], redirect);
      assert.deepEqual(result.requests, []);
      assert.equal(result.accessClaims[ns + "realm"], "pasofi-customer");
    }
    for (const event of [
      live({ client: { client_id: client } }),
      live({ transaction: { redirect_uri: web } }),
      live({ resource_server: { identifier: audience }, request: { query: { audience } } }),
    ]) {
      const result = await execute(code, event);
      assert.deepEqual(result.denials, ["PasoFi sign-in is unavailable for this application."], JSON.stringify(event));
      assert.deepEqual(result.accessClaims, {});
    }
    const shared = await execute(code, live({ connection: { name: "Username-Password-Authentication", strategy: "auth0" },
      client: { client_id: "SharedPasoFiWeb0000000000000001" } }));
    assert.equal(shared.requests.length, 1);
    assert.deepEqual(shared.denials, []);
  });
}

test("without PasoFi secrets, sign-up uses the production PasoFi settings in the code", async () => {
  for (const redirect of productionCallbacks) {
    const result = await register(signup({ client: production.client, secrets: onesaOnly,
      transaction: { protocol: "oidc-basic-profile", redirect_uri: redirect, response_type: ["code"] } }));
    assert.deepEqual(result.denials, [], redirect);
    assert.deepEqual(result.requests, []);
  }
  const elsewhere = await register(signup({ secrets: onesaOnly }));
  assert.deepEqual(elsewhere.denials, [["pasofi_customer_registration_required", "Sign-up is unavailable from this page."]]);
  const off = await register(signup({ client: production.client, secrets: { ...onesaOnly, PASOFI_CUSTOMER_CONNECTION: "" },
    transaction: { protocol: "oidc-basic-profile", redirect_uri: productionCallbacks[0], response_type: ["code"] } }));
  assert.equal(off.requests.length, 1);
});

async function register(event) {
  const result = { denials: [], requests: [], logs: [] };
  const exports = {}, console = { log: (line) => result.logs.push(line) };
  runInNewContext(registration, { exports, URL, AbortSignal, console, fetch: async (url, init) => {
    result.requests.push({ url: String(url), body: JSON.parse(init.body) });
    return new Response(null, { status: 204 });
  } });
  await exports.onExecutePreUserRegistration(event, { access: { deny: (code, message) => result.denials.push([code, message]) } });
  return result;
}
function signup(overrides = {}) {
  return {
    client: { client_id: client },
    connection: { name: "pasofi-customers", strategy: "auth0" },
    transaction: { protocol: "oidc-basic-profile", redirect_uri: app, response_type: ["code"] },
    secrets: { ...settings },
    ...overrides,
  };
}

test("PasoFi sign-up is allowed from PasoFi's own callbacks only", async () => {
  for (const event of [signup(), signup({ transaction: { protocol: "oidc-basic-profile", redirect_uri: web } }),
    signup({ client: undefined })]) {
    const result = await register(event);
    assert.deepEqual(result.denials, []);
    assert.deepEqual(result.requests, []);
  }
  for (const event of [
    signup({ transaction: { protocol: "oidc-basic-profile", redirect_uri: "smartfarmer://onesa/callback" } }),
    signup({ client: { client_id: "OtherProductClient00000000000001" } }),
    signup({ transaction: undefined }),
    signup({ transaction: { protocol: "oidc-basic-profile", redirect_uri: app, response_type: ["token"] } }),
  ]) {
    const result = await register(event);
    assert.deepEqual(result.denials, [["pasofi_customer_registration_required", "Sign-up is unavailable from this page."]]);
    assert.deepEqual(result.requests, []);
  }
});

test("PasoFi sign-up without redirect_uri relies on the PasoFi client", async () => {
  // The live hosted sign-up event on 2026-12-06 had no redirect_uri and no response_type.
  const hosted = { protocol: "oidc-basic-profile" };
  for (const event of [signup({ transaction: hosted }),
    signup({ client: production.client, secrets: onesaOnly, transaction: hosted }),
    signup({ transaction: { ...hosted, redirect_uri: "" } }), signup({ transaction: { ...hosted, redirect_uri: null } })]) {
    const result = await register(event);
    assert.deepEqual(result.denials, []);
    assert.deepEqual(result.requests, []);
    assert.equal(JSON.parse(result.logs[0]).event, "pasofi_signup_by_client");
  }
  for (const event of [signup({ client: undefined, transaction: hosted }), signup({ client: {}, transaction: hosted }),
    signup({ client: { client_id: "OtherProductClient00000000000001" }, transaction: hosted }),
    signup({ transaction: { protocol: "oauth2-password" } }),
    signup({ client: production.client, secrets: { ...onesaOnly, PASOFI_CUSTOMER_CLIENTS: "" }, transaction: hosted })]) {
    const result = await register(event);
    assert.deepEqual(result.denials, [["pasofi_customer_registration_required", "Sign-up is unavailable from this page."]]);
    assert.deepEqual(result.requests, []);
  }
});

test("a refused PasoFi sign-up logs every failed check within Auth0's 256-character log limit", async () => {
  const result = await register(signup({ client: { client_id: "OtherProductClient00000000000001" },
    transaction: { protocol: "oauth2-resource-owner-jwt-bearer", response_type: ["token", "id_token"],
      redirect_uri: "https://a-rather-long-host-name.example.com/" + "p".repeat(200) + "?email=person@example.com" } }));
  assert.equal(result.denials.length, 1);
  const line = result.logs.find((entry) => entry.includes("pasofi_signup_checks"));
  assert.ok(line.length <= 256, `${line.length} characters`);
  const logged = JSON.parse(line);
  assert.deepEqual(logged.f, ["protocol", "responseType", "client", "callback"]);
  assert.equal(logged.h, "a-rather-long-host-name.example.com");
  assert.ok(!line.includes("person@example.com"));
});

test("other connections keep the Onesa sign-up rules", async () => {
  const result = await register(signup({ connection: { name: "Username-Password-Authentication", strategy: "auth0" },
    client: { client_id: "SharedPasoFiWeb0000000000000001" },
    transaction: { protocol: "oidc-basic-profile", redirect_uri: web, response_type: ["code"] } }));
  assert.equal(result.requests.length, 1);
  assert.equal(result.requests[0].url, "https://account.onesa.test/internal/signup-entry");
  assert.deepEqual(result.denials, []);
});
