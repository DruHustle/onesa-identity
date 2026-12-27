import test from "node:test";
import assert from "node:assert/strict";
import stepUp from "../auth0/step-up.cjs";
import policy from "../auth0/post-login.cjs";

const mfa = "http://schemas.openid.net/pape/policies/2007/06/multi-factor";
const operation = "urn:onesa:authentication:operation-mfa";
const pasoFiCustomer = "urn:onesa:authentication:pasofi-customer";
const nonce = "Abcd1234".repeat(6);
const ns = "https://onesa.eu/claims/";
const decision = { user_id: "28994d67-999a-4a13-886b-9fafb2d54fc2", product: "portal", roles: ["administrator"] };

function fixture() {
  const claims = {}, challenges = [], enrollments = [], denials = [];
  const transaction = {
    protocol: "oidc-basic-profile", prompt: ["login"], acr_values: [mfa, operation], metadata: {},
  };
  const event = {
    transaction, request: { query: { nonce, max_age: "0" } },
    user: { user_id: "auth0|test", email_verified: true, enrolledFactors: [{ type: "otp" }] },
    client: { client_id: "portal-client" }, resource_server: { identifier: "https://api.portal.onesa.test" },
    secrets: { POLICY_ORIGIN: "https://identity.onesa.test", POLICY_URL: "https://identity.onesa.test/internal/decision", POLICY_KEY: "fixture" },
    authentication: { methods: [{ name: "mfa", timestamp: new Date(Date.now() - 60000).toISOString() }] },
  };
  const api = {
    access: { deny: reason => denials.push(reason) },
    transaction: { setMetadata: (name, value) => { transaction.metadata[name] = value; } },
    authentication: { challengeWithAny: factors => challenges.push(factors), enrollWithAny: factors => enrollments.push(factors) },
    accessToken: { setCustomClaim: (key, value) => { claims[key] = value; } },
  };
  return { event, transaction, api, claims, challenges, enrollments, denials };
}

test("interactive baseline uses a sequenced challenge or first enrollment and never binds an operation", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json(decision));
  for (const acr of [[mfa], "openid " + mfa]) {
    const f = fixture();
    f.transaction.acr_values = acr;
    f.transaction.prompt = [];
    await stepUp.onExecutePostLogin(f.event, f.api);
    assert.deepEqual(f.challenges, [[{ type: "otp" }]]);
    assert.deepEqual(f.transaction.metadata, {});
    await policy.onExecutePostLogin(f.event, f.api);
    assert.ok(f.claims[ns + "mfa_time"]);
    assert.equal(f.claims[ns + "operation_mfa_nonce"], undefined);
  }
  const first = fixture();
  first.transaction.acr_values = [mfa];
  first.event.user.enrolledFactors = [{ type: "email" }];
  await stepUp.onExecutePostLogin(first.event, first.api);
  assert.equal(first.challenges.length, 0);
  assert.ok(first.enrollments[0].some(factor => factor.type === "otp"));
  assert.ok(!first.enrollments[0].some(factor => factor.type === "email"));
});

test("operation proof is bound to the original nonce after a completed enrolled challenge", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json(decision));
  const f = fixture();
  await stepUp.onExecutePostLogin(f.event, f.api);
  assert.deepEqual(f.challenges, [[{ type: "otp" }]]);
  f.event.request.query = { state: "provider-resume" };
  const completedAt = new Date();
  f.event.authentication.methods.push({ name: "mfa", timestamp: completedAt.toISOString() });
  await policy.onExecutePostLogin(f.event, f.api);
  assert.deepEqual(f.denials, []);
  assert.equal(f.claims[ns + "operation_mfa_nonce"], nonce);
  assert.equal(f.claims[ns + "mfa_time"], Math.floor(+completedAt / 1000));
  assert.equal(f.claims[ns + "user_id"], decision.user_id);
});

test("refresh, no MFA and lookalike ACR requests never start a challenge or mint an operation claim", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json(decision));
  for (const [protocol, acr] of [["oauth2-refresh-token", [operation, mfa]],
    ["oidc-basic-profile", []], ["oidc-basic-profile", mfa + "-unrelated"]]) {
    const f = fixture();
    Object.assign(f.transaction, { protocol, acr_values: acr });
    await stepUp.onExecutePostLogin(f.event, f.api);
    await policy.onExecutePostLogin(f.event, f.api);
    assert.deepEqual(f.challenges, []);
    assert.deepEqual(f.enrollments, []);
    assert.deepEqual(f.transaction.metadata, {});
    assert.equal(f.claims[ns + "operation_mfa_nonce"], undefined);
  }
});

test("PasoFi renewal reassesses the product grant without minting fresh MFA evidence", async t => {
  let permitted = true;
  t.mock.method(globalThis,"fetch",async () => permitted
    ? Response.json({...decision,product:"pasofi",roles:["agent"],require_mfa:true})
    : new Response(null,{status:403}));
  const renewal = fixture();
  renewal.transaction.protocol = "oauth2-refresh-token";
  renewal.event.authentication.methods = [];
  await policy.onExecutePostLogin(renewal.event,renewal.api);
  assert.deepEqual(renewal.denials,[]);
  assert.deepEqual(renewal.claims[ns+"roles"],["agent"]);
  assert.equal(renewal.claims[ns+"mfa_time"],undefined);
  permitted=false;
  const revoked=fixture();
  revoked.transaction.protocol="oauth2-refresh-token";
  await policy.onExecutePostLogin(revoked.event,revoked.api);
  assert.equal(revoked.denials.length,1);
  assert.deepEqual(revoked.claims,{});
});

test("PasoFi customer entry receives only customer access, even for an administrator", async t => {
  let role = "administrator";
  let decisionStatus = 200;
  const endpoints = [];
  t.mock.method(globalThis, "fetch", async url => {
    endpoints.push(new URL(url).pathname);
    return decisionStatus === 200
      ? Response.json({ ...decision, product: "pasofi", roles: [role], require_mfa: role === "administrator" })
      : new Response(null, { status: decisionStatus });
  });
  for (const [grantedRole, acr] of [["administrator", [pasoFiCustomer]], ["customer", pasoFiCustomer]]) {
    role = grantedRole;
    const f = fixture();
    f.transaction.acr_values = acr;
    f.event.authentication.methods = [];
    await stepUp.onExecutePostLogin(f.event, f.api);
    await policy.onExecutePostLogin(f.event, f.api);
    assert.deepEqual(f.denials, []);
    assert.deepEqual(f.challenges, []);
    assert.deepEqual(f.enrollments, []);
    assert.deepEqual(f.claims, {
      [ns + "user_id"]: decision.user_id,
      [ns + "products"]: ["pasofi"],
      [ns + "roles"]: ["customer"],
    });
  }
  assert.deepEqual(endpoints, Array(4).fill("/internal/decision"));

  role = "administrator";
  const mixed = fixture();
  mixed.transaction.acr_values = [mfa, pasoFiCustomer];
  await policy.onExecutePostLogin(mixed.event, mixed.api);
  assert.equal(mixed.denials.length, 1);
  assert.deepEqual(mixed.claims, {});

  decisionStatus = 403;
  const revoked = fixture();
  revoked.transaction.acr_values = [pasoFiCustomer];
  await policy.onExecutePostLogin(revoked.event, revoked.api);
  assert.equal(revoked.denials.length, 1);
  assert.deepEqual(revoked.claims, {});
});

test("interactive PasoFi staff sign-in requires the one-use Authenticator continuation", async t => {
  const ticket = "A".repeat(43), state = "original-provider-state-a", browserReceipt = "R".repeat(43);
  let consumed = false;
  let allowEnrollment = true;
  t.mock.method(globalThis,"fetch",async (url, options) => {
    const location = new URL(url);
    const body = JSON.parse(options.body);
    assert.equal(location.origin,"https://identity.onesa.test");
    if(location.pathname==="/internal/decision")return Response.json({...decision,product:"pasofi",roles:["agent"],require_mfa:true});
    assert.equal(body.subject,"auth0|test");
    assert.equal(body.clientId,"portal-client");
    assert.equal(body.audience,"https://api.portal.onesa.test");
    if(location.pathname.endsWith("/start")) {
      assert.equal(body.continuation, "state");
      assert.equal(body.bindBrowser, true);
      assert.equal(body.allowEnrollment, allowEnrollment);
      return Response.json({ticket});
    }
    if(consumed || body.receipt!==undefined || body.browserReceipt!==browserReceipt || body.state!==state)return new Response(null,{status:403});
    consumed=true;
    return Response.json({mfaTime:Math.floor(Date.now()/1000)});
  });
  const f=fixture();
  f.transaction.acr_values=[mfa];
  f.event.authentication.methods=[{ name: "pwd", timestamp: new Date().toISOString() }];
  const redirects=[];
  f.api.redirect={canRedirect:()=>true,sendUserTo:(url,params)=>redirects.push([url,params])};
  await policy.onExecutePostLogin(f.event,f.api);
  assert.deepEqual(redirects,[["https://identity.onesa.test/account/pasofi-authenticator",{query:{ticket}}]]);
  assert.deepEqual(f.claims,{});
  f.event.request.query={state,onesa_browser_receipt:browserReceipt};
  await policy.onContinuePostLogin(f.event,f.api);
  assert.equal(f.claims[ns+"products"][0],"pasofi");
  assert.ok(f.claims[ns+"mfa_time"]);
  await policy.onContinuePostLogin(f.event,f.api);
  assert.equal(f.denials.length,1);
  allowEnrollment = false;
  f.event.authentication.methods = [{ name: "pwd", timestamp: new Date(Date.now() - 360000).toISOString() }];
  await policy.onExecutePostLogin(f.event,f.api);
  assert.equal(redirects.length, 2);
});

test("every product administrator verifies with Identity's authenticator during sign-in", async t => {
  const ticket = "B".repeat(43), state = "original-provider-state-b";
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    const location = new URL(url);
    const body = JSON.parse(options.body);
    calls.push(location.pathname);
    if (location.pathname === "/internal/decision")
      return Response.json({ ...decision, product: "factory", roles: ["administrator"], require_mfa: true });
    assert.equal(body.audience, "https://api.portal.onesa.test");
    if (location.pathname.endsWith("/start")) return Response.json({ ticket });
    return body.state === state ? Response.json({ mfaTime: Math.floor(Date.now() / 1000) }) : new Response(null, { status: 403 });
  });
  const f = fixture();
  Object.assign(f.transaction, { acr_values: [], prompt: [] });
  f.event.authentication.methods = [{ name: "pwd", timestamp: new Date().toISOString() }];
  const redirects = [];
  f.api.redirect = { canRedirect: () => true, sendUserTo: (url, params) => redirects.push([url, params]) };
  await policy.onExecutePostLogin(f.event, f.api);
  assert.deepEqual(redirects, [["https://identity.onesa.test/account/pasofi-authenticator", { query: { ticket } }]]);
  assert.deepEqual(f.claims, {});
  f.event.request.query = { state };
  await policy.onContinuePostLogin(f.event, f.api);
  assert.deepEqual(f.denials, []);
  assert.deepEqual(f.claims[ns + "products"], ["factory"]);
  assert.deepEqual(f.claims[ns + "roles"], ["administrator"]);
  assert.ok(Number.isSafeInteger(f.claims[ns + "mfa_time"]));
  assert.equal(f.claims[ns + "platform_administrator"], undefined);
  // A refresh cannot show the authenticator, so an administrator signs in again.
  const renewal = fixture();
  Object.assign(renewal.transaction, { protocol: "oauth2-refresh-token", acr_values: [], prompt: [] });
  renewal.event.authentication.methods = [{ name: "pwd", timestamp: new Date(Date.now() - 600000).toISOString() }];
  renewal.api.redirect = f.api.redirect;
  await policy.onExecutePostLogin(renewal.event, renewal.api);
  assert.equal(renewal.denials.length, 1);
  assert.deepEqual(renewal.claims, {});
  assert.equal(redirects.length, 1);
  // A role without require_mfa signs in without the authenticator.
  t.mock.method(globalThis, "fetch", async () => Response.json({ ...decision, product: "factory", roles: ["user"] }));
  const user = fixture();
  Object.assign(user.transaction, { acr_values: [], prompt: [] });
  user.event.authentication.methods = [];
  user.api.redirect = f.api.redirect;
  await policy.onExecutePostLogin(user.event, user.api);
  assert.deepEqual(user.claims[ns + "roles"], ["user"]);
  assert.equal(redirects.length, 1);
});

test("the policy passes the validated callback so a shared internal audience can select the tool", async t => {
  const ticket = "C".repeat(43), state = "original-provider-state-c";
  const callback = "https://docs.internal.onesa.test/callback";
  const bodies = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    const location = new URL(url), body = JSON.parse(options.body);
    bodies.push([location.pathname, body.redirectUri]);
    if (location.pathname === "/internal/decision")
      return Response.json({ ...decision, product: "internal-documents", roles: ["editor"], require_mfa: true });
    if (location.pathname.endsWith("/start")) return Response.json({ ticket });
    return Response.json({ mfaTime: Math.floor(Date.now() / 1000) });
  });
  const f = fixture();
  Object.assign(f.transaction, { acr_values: [], prompt: [], redirect_uri: callback });
  f.event.authentication.methods = [{ name: "pwd", timestamp: new Date().toISOString() }];
  f.api.redirect = { canRedirect: () => true, sendUserTo: () => {} };
  await policy.onExecutePostLogin(f.event, f.api);
  f.event.request.query = { state };
  await policy.onContinuePostLogin(f.event, f.api);
  assert.deepEqual(bodies, [
    ["/internal/decision", callback], ["/internal/pasofi-authenticator/start", callback],
    ["/internal/decision", callback], ["/internal/pasofi-authenticator/finish", callback],
  ]);
  assert.deepEqual(f.claims[ns + "products"], ["internal-documents"]);
  const refresh = fixture();
  Object.assign(refresh.transaction, { protocol: "oauth2-refresh-token", acr_values: [], prompt: [] });
  bodies.length = 0;
  await policy.onExecutePostLogin(refresh.event, refresh.api);
  assert.deepEqual(bodies, [["/internal/decision", undefined]]);
});

test("an internal staff tool reuses a code from the same Auth0 session for eight hours; step-up and everyone else verify again", async t => {
  const ticket = "D".repeat(43), now = Math.floor(Date.now() / 1000);
  let answer = { ...decision, product: "internal-documents", roles: ["editor"], require_mfa: true, factor_time: now - 3600 };
  const bodies = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    const location = new URL(url), body = JSON.parse(options.body);
    bodies.push([location.pathname, body.session]);
    if (location.pathname === "/internal/decision") return Response.json(answer);
    if (location.pathname.endsWith("/start")) return Response.json({ ticket });
    return Response.json({ mfaTime: Math.floor(Date.now() / 1000) });
  });
  const signIn = (changes = {}) => {
    const f = fixture();
    Object.assign(f.transaction, { acr_values: [], prompt: [] }, changes.transaction);
    f.event.request.query = changes.query ?? {};
    f.event.session = "session" in changes ? changes.session : { id: "auth0-session-of-the-editors-laptop" };
    f.event.authentication.methods = [{ name: "pwd", timestamp: new Date(Date.now() - 7200000).toISOString() }];
    f.redirects = [];
    f.api.redirect = { canRedirect: () => changes.silent !== true, sendUserTo: (to, params) => f.redirects.push([to, params]) };
    return f;
  };
  // Same session, code entered an hour ago: no new code, the real time is issued.
  const reused = signIn();
  await policy.onExecutePostLogin(reused.event, reused.api);
  assert.deepEqual(reused.redirects, []);
  assert.deepEqual(reused.denials, []);
  assert.equal(reused.claims[ns + "mfa_time"], now - 3600);
  assert.deepEqual(reused.claims[ns + "products"], ["internal-documents"]);
  assert.deepEqual(bodies.at(-1), ["/internal/decision", "auth0-session-of-the-editors-laptop"]);
  // A silent renewal (prompt=none) works too: no redirect is needed.
  const silent = signIn({ silent: true });
  await policy.onExecutePostLogin(silent.event, silent.api);
  assert.deepEqual(silent.denials, []);
  assert.equal(silent.claims[ns + "mfa_time"], now - 3600);
  // A step-up ACR, prompt=login or max_age=0 asks for a fresh code.
  for (const changes of [{ transaction: { acr_values: [mfa] } }, { transaction: { prompt: ["login"] } },
    { query: { max_age: "0" } }, { query: { prompt: "login" } }]) {
    const fresh = signIn(changes);
    await policy.onExecutePostLogin(fresh.event, fresh.api);
    assert.deepEqual(fresh.redirects, [["https://identity.onesa.test/account/pasofi-authenticator", { query: { ticket } }]]);
    assert.deepEqual(fresh.claims, {});
  }
  // Without a session id nothing is reused, even if a factor time came back.
  const sessionless = signIn({ session: undefined });
  await policy.onExecutePostLogin(sessionless.event, sessionless.api);
  assert.equal(sessionless.redirects.length, 1);
  assert.deepEqual(bodies.slice(-2), [["/internal/decision", undefined], ["/internal/pasofi-authenticator/start", undefined]]);
  // Older than eight hours, or in the future: verify again.
  for (const factor_time of [now - 8 * 3600 - 5, now + 60]) {
    answer = { ...answer, factor_time };
    const stale = signIn();
    await policy.onExecutePostLogin(stale.event, stale.api);
    assert.equal(stale.redirects.length, 1);
  }
  // Platform administrators and other products never reuse a code.
  for (const other of [
    { ...decision, product: "portal", roles: ["administrator"], require_mfa: true, platform_administrator: true, factor_time: now - 60 },
    { ...decision, product: "logistics", roles: ["administrator"], require_mfa: true, factor_time: now - 60 },
  ]) {
    answer = other;
    const strict = signIn();
    await policy.onExecutePostLogin(strict.event, strict.api);
    assert.equal(strict.redirects.length, 1);
    assert.deepEqual(strict.claims, {});
  }
  // A refresh names its session; with no code remembered there it is refused.
  answer = { ...decision, product: "internal-documents", roles: ["editor"], require_mfa: true };
  const renewal = signIn({ transaction: { protocol: "oauth2-refresh-token" } });
  await policy.onExecutePostLogin(renewal.event, renewal.api);
  assert.equal(renewal.denials.length, 1);
  assert.deepEqual(bodies.at(-1), ["/internal/decision", "auth0-session-of-the-editors-laptop"]);
  // The code entered after a redirect is recorded against this session.
  const entered = signIn({ transaction: { acr_values: [mfa] } });
  await policy.onExecutePostLogin(entered.event, entered.api);
  entered.event.request.query = { state: "original-provider-state-d" };
  await policy.onContinuePostLogin(entered.event, entered.api);
  assert.deepEqual(entered.denials, []);
  assert.deepEqual(bodies.filter(([path]) => path.endsWith("/finish")).at(-1), ["/internal/pasofi-authenticator/finish", "auth0-session-of-the-editors-laptop"]);
  assert.ok(now - entered.claims[ns + "mfa_time"] <= 1);
});

test("a refresh keeps the session's code for eight hours for staff tools and opted-in products, and nothing else", async t => {
  const now = Math.floor(Date.now() / 1000);
  let answer;
  const bodies = [], logs = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    bodies.push([new URL(url).pathname, JSON.parse(options.body).session]);
    return Response.json(answer);
  });
  t.mock.method(console, "log", line => logs.push(line));
  const refresh = (changes = {}) => {
    const f = fixture();
    Object.assign(f.transaction, { protocol: "oauth2-refresh-token", acr_values: [], prompt: [] }, changes.transaction);
    f.event.request.query = {};
    f.event.session = "session" in changes ? changes.session : { id: "auth0-session-of-the-admins-laptop" };
    f.event.authentication.methods = [{ name: "pwd", timestamp: new Date(Date.now() - 7200000).toISOString() }];
    f.api.redirect = { canRedirect: () => false, sendUserTo: () => assert.fail("a refresh cannot redirect") };
    return f;
  };
  const staff = { ...decision, product: "internal-documents", roles: ["editor"], require_mfa: true };
  const admin = { ...decision, product: "factory", roles: ["administrator"], require_mfa: true };
  // An internal staff tool, and a product that opted in, keep the real code time.
  for (const kept of [
    { ...staff, factor_time: now - 3600, factor_session: true },
    { ...staff, factor_time: now - 3600 },
    { ...admin, factor_time: now - 7 * 3600, factor_session: true },
    // A refresh token from a step-up sign-in still renews.
    { ...admin, factor_time: now - 600, factor_session: true, transaction: { acr_values: [mfa] } },
  ]) {
    const { transaction, ...body } = kept;
    answer = body;
    const f = refresh({ transaction });
    await policy.onExecutePostLogin(f.event, f.api);
    assert.deepEqual(f.denials, []);
    assert.equal(f.claims[ns + "mfa_time"], body.factor_time);
    assert.deepEqual(f.claims[ns + "products"], [body.product]);
    assert.deepEqual(f.claims[ns + "roles"], body.roles);
    assert.deepEqual(bodies.at(-1), ["/internal/decision", "auth0-session-of-the-admins-laptop"]);
    assert.equal(logs.at(-1), "onesa refresh: session named, factor kept");
  }
  // Refused: a product that has not opted in, no code in this session (another
  // session, an authenticator reset, sign-out), a code older than eight hours
  // or in the future, no session at all, and a platform administrator.
  for (const [refused, changes] of [
    [{ ...admin, factor_time: now - 60 }],
    [admin],
    [staff],
    [{ ...admin, factor_time: now - 8 * 3600 - 5, factor_session: true }],
    [{ ...admin, factor_time: now + 60, factor_session: true }],
    [{ ...admin, factor_time: "yesterday", factor_session: true }],
    [{ ...admin, factor_time: now - 60, factor_session: true }, { session: undefined }],
    [{ ...admin, factor_time: now - 60, factor_session: true }, { session: { id: "short" } }],
    [{ ...decision, roles: ["administrator"], require_mfa: true, platform_administrator: true, factor_time: now - 60, factor_session: true }],
  ]) {
    answer = refused;
    const f = refresh(changes);
    await policy.onExecutePostLogin(f.event, f.api);
    assert.equal(f.denials.length, 1, JSON.stringify(refused));
    assert.equal(f.claims[ns + "user_id"], undefined);
    assert.equal(f.claims[ns + "mfa_time"], undefined);
  }
  assert.equal(logs.at(-3), "onesa refresh: session absent, factor missing");
  // The log line names no person, session or product.
  for (const line of logs) assert.match(line, /^onesa refresh: session (named|absent), factor (kept|missing)$/);
  // PasoFi staff renew by PasoFi's own rules: no factor time is asserted.
  answer = { ...decision, product: "pasofi", roles: ["agent"], require_mfa: true, factor_time: now - 60, factor_session: true };
  const pasofi = refresh();
  await policy.onExecutePostLogin(pasofi.event, pasofi.api);
  assert.deepEqual(pasofi.denials, []);
  assert.equal(pasofi.claims[ns + "mfa_time"], undefined);
  // On sign-in, an opted-in product reuses the session's code too, and its
  // step-up request (the multi-factor ACR) always asks for a new one.
  answer = { ...admin, factor_time: now - 3600, factor_session: true };
  for (const [acr_values, fresh] of [[[], false], [[mfa], true]]) {
    const f = refresh({ transaction: { protocol: "oidc-basic-profile", acr_values } });
    const redirects = [];
    f.api.redirect = { canRedirect: () => true, sendUserTo: (to, params) => redirects.push([to, params]) };
    t.mock.method(globalThis, "fetch", async url => new URL(url).pathname === "/internal/decision"
      ? Response.json(answer) : Response.json({ ticket: "E".repeat(43) }));
    await policy.onExecutePostLogin(f.event, f.api);
    assert.deepEqual(f.denials, []);
    assert.equal(redirects.length, fresh ? 1 : 0);
    assert.equal(f.claims[ns + "mfa_time"], fresh ? undefined : now - 3600);
  }
  // A customer refresh logs nothing.
  answer = { ...decision, product: "factory", roles: ["user"] };
  const before = logs.length;
  const customer = refresh();
  await policy.onExecutePostLogin(customer.event, customer.api);
  assert.deepEqual(customer.denials, []);
  assert.equal(logs.length, before);
});

test("a verified Onesa Account sign-in needs no policy call, as in production", async t => {
  const calls = t.mock.method(globalThis, "fetch", async () => Response.json(decision));
  const account = () => {
    const f = fixture();
    Object.assign(f.transaction, { acr_values: [], prompt: [] });
    f.event.client = { client_id: "rJDO4bCpQpsJpcIhjMrniqobc5ELEup3" };
    f.event.resource_server = { identifier: "https://onesa.eu.auth0.com/userinfo" };
    f.event.request = { query: {} };
    return f;
  };
  const direct = account();
  await policy.onExecutePostLogin(direct.event, direct.api);
  assert.equal(calls.mock.callCount(), 0);
  assert.deepEqual(direct.denials, []);
  assert.deepEqual(direct.claims, {});
  // An unverified address, an API audience or a refresh still goes through the policy.
  for (const change of [
    f => { f.event.user.email_verified = false; },
    f => { f.event.request.query.audience = "https://api.portal.onesa.test"; },
    f => { f.transaction.protocol = "oauth2-refresh-token"; },
  ]) {
    const f = account();
    change(f);
    const before = calls.mock.callCount();
    await policy.onExecutePostLogin(f.event, f.api);
    assert.ok(f.denials.length > 0 || calls.mock.callCount() > before);
  }
  const other = account();
  other.event.client = { client_id: "portal-client" };
  const before = calls.mock.callCount();
  await policy.onExecutePostLogin(other.event, other.api);
  assert.equal(calls.mock.callCount(), before + 1);
});

test("operation requires the browser code flow, reauthentication, nonce, and existing enrollment", async () => {
  for (const modify of [
    f => { f.transaction.protocol = "oauth2-password"; },
    f => { f.transaction.prompt = ["none"]; },
    f => { f.transaction.prompt = []; },
    f => { f.transaction.acr_values = [operation]; },
    f => { delete f.event.request.query.max_age; },
    f => { f.event.request.query.max_age = "300"; },
    f => { f.event.request.query.nonce = ["invalid"]; },
    f => { f.event.user.enrolledFactors = []; },
    f => { f.event.user.enrolledFactors = [{ type: "email" }]; },
    f => { f.event.user.enrolledFactors = [{ type: "unsupported" }]; },
    f => { delete f.event.user.enrolledFactors; },
  ]) {
    const f = fixture();
    modify(f);
    await stepUp.onExecutePostLogin(f.event, f.api);
    assert.equal(f.denials.length, 1);
    assert.deepEqual(f.enrollments, []);
    assert.deepEqual(f.challenges, []);
    assert.deepEqual(f.transaction.metadata, {});
  }
});

test("policy refuses cached MFA, future MFA, missing challenge metadata and non-Portal decisions", async t => {
  let outcome = decision;
  t.mock.method(globalThis, "fetch", async () => Response.json(outcome));
  for (const modify of [
    f => { f.event.authentication.methods = []; },
    f => { f.event.authentication.methods.pop(); }, // Only the previous session factor remains.
    f => { f.event.authentication.methods.push({ name: "mfa", timestamp: new Date(Date.now() + 60000).toISOString() }); },
    f => { f.transaction.metadata = {}; },
    f => { f.transaction.metadata.onesa_operation_mfa_minimum = 0; },
    f => { f.transaction.metadata.onesa_operation_mfa_nonce = ""; },
    () => { outcome = { ...decision, product: "farmer" }; },
    () => { outcome = { selfservice: true }; },
  ]) {
    outcome = decision;
    const f = fixture();
    await stepUp.onExecutePostLogin(f.event, f.api);
    f.event.authentication.methods.push({ name: "mfa", timestamp: new Date().toISOString() });
    modify(f);
    await policy.onExecutePostLogin(f.event, f.api);
    assert.equal(f.denials.length, 1);
    assert.deepEqual(f.claims, {});
  }
});

test("provider history from before the operation is rejected even within the same second", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json(decision));
  const f = fixture();
  f.event.authentication.methods = [{ name: "mfa", timestamp: new Date().toISOString() }];
  await stepUp.onExecutePostLogin(f.event, f.api);
  await policy.onExecutePostLogin(f.event, f.api);
  assert.equal(f.denials.length, 1);
  assert.deepEqual(f.claims, {});
});


test("normal shared-admin login without an ACR challenges before issuing the approved product role", async t => {
  let response = { ...decision, product: "ai", require_mfa: true };
  t.mock.method(globalThis, "fetch", async () => Response.json(response));
  const f = fixture();
  f.transaction.acr_values = [];
  f.transaction.prompt = [];
  f.event.authentication.methods = [];
  await stepUp.onExecutePostLogin(f.event, f.api);
  assert.deepEqual(f.challenges, [[{ type: "otp" }]]);
  await policy.onExecutePostLogin(f.event, f.api);
  assert.equal(f.denials.length, 1);
  assert.deepEqual(f.claims, {});
  f.event.authentication.methods.push({ name: "mfa", timestamp: new Date().toISOString() });
  await policy.onExecutePostLogin(f.event, f.api);
  assert.deepEqual(f.claims[ns + "roles"], ["administrator"]);
  assert.deepEqual(f.claims[ns + "products"], ["ai"]);
  response = { ...decision, roles: ["administrator"], require_mfa: true, portal_staff_registration: true };
  await policy.onExecutePostLogin(f.event, f.api);
  assert.equal(f.claims[ns + "portal_staff_registration"], true);
  const normal = fixture();
  normal.transaction.acr_values = [];
  normal.event.authentication.methods = [];
  response = { ...decision, product: "ai", roles: ["user"] };
  await stepUp.onExecutePostLogin(normal.event, normal.api);
  await policy.onExecutePostLogin(normal.event, normal.api);
  assert.equal(normal.challenges.length, 0);
  assert.deepEqual(normal.claims[ns + "roles"], ["user"]);
});

test("hosted signup requires Auth0's Account client or its exclusively registered code callback", async (t) => {
  const { default: action } = await import("../auth0/pre-registration.cjs");
  const callback = "https://account.onesa.test/callback";
  const transaction = {
    protocol: "oidc-basic-profile",
    redirect_uri: callback,
    requested_scopes: ["openid", "email"],
    response_type: ["code"],
  };
  const event = {
    connection: { id: "con_fixture", name: "Username-Password-Authentication", strategy: "auth0" },
    request: { method: "POST", body: { client_id: "account", redirect_uri: callback } },
    tenant: { id: "onesa-fixture" },
    user: { email: "signup@example.test" },
    secrets: { ACCOUNT_CLIENT_ID: "account", ACCOUNT_CALLBACK_URL: callback },
    transaction,
  };
  const log = t.mock.method(console, "log", () => {});
  for (const [override, reason] of [
    [{ client: { client_id: "account" } }, null],
    [{ client: { client_id: "account" }, transaction: {} }, null],
    [{}, null],
    [{ transaction: { ...transaction, response_type: undefined } }, null],
    [{ client: { client_id: "product", name: "Onesa Account" } }, "account_client_mismatch"],
    [{ transaction: undefined, client: { client_id: "account" } }, "hosted_transaction_missing"],
    [{ transaction: undefined }, "hosted_transaction_missing"],
    [{ transaction: { ...transaction, redirect_uri: "https://product.onesa.test/callback" } }, "account_callback_unconfirmed"],
    [{ transaction: { ...transaction, redirect_uri: callback + "?lookalike=1" } }, "account_callback_unconfirmed"],
    [{ transaction: { ...transaction, protocol: "oauth2-password" } }, "account_callback_unconfirmed"],
    [{ transaction: { ...transaction, response_type: ["token"] } }, "account_callback_unconfirmed"],
    [{ secrets: { ACCOUNT_CLIENT_ID: "account" } }, "account_callback_unconfirmed"],
    [{ secrets: { ACCOUNT_CALLBACK_URL: callback } }, "account_client_unconfigured"],
  ]) {
    const denied = [];
    log.mock.resetCalls();
    await action.onExecutePreUserRegistration({ ...event, ...override },
      { access: { deny: code => denied.push(code) } });
    assert.deepEqual(denied, reason ? ["onesa_account_registration_required"] : []);
    assert.deepEqual(log.mock.calls.map(call => JSON.parse(call.arguments[0])),
      reason ? [{ event: "onesa_signup_entry_denied", reason }] : []);
  }
});
