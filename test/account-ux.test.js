import test from "node:test";
import assert from "node:assert/strict";
import { openStore } from "../src/store.js";
import { createApp } from "../src/web.js";
import { productLaunchLinks, launchKey, registrationReturns } from "../src/registration-returns.js";
import { authenticatorCode } from "../src/authenticator.js";

const origin = "https://account.onesa.test";
const issuer = "https://auth.onesa.test/";
const policyKey = "isolated-test-policy-key";

async function fixture(t, { productLinks, auth0LogoutEnabled = false, grants = [["farmer", "user"]] } = {}) {
  const store = openStore(":memory:");
  t.after(() => store.db.close());
  const account = store.register(issuer, "auth0|member", "member@onesa.test", "", "user");
  let revision = 1;
  store.change("bootstrap", account.id, revision++, { kind: "status", status: "active" });
  for (const [product, role] of grants)
    store.change("bootstrap", account.id, revision++, { kind: "grant", product, role, status: "active" });
  const env = {
    origin, issuer, clientId: "account-client", policyKey, auth0LogoutEnabled,
    connection: "Username-Password-Authentication",
    authenticatorKey: Buffer.alloc(32, 7),
    registrationReturns: registrationReturns("https://account.onesa.eu"),
    productLinks,
    resources: new Map([
      ["https://api.farmer.onesa.test", { product: "farmer", clients: ["farmer-web"] }],
      ["https://api.pasofi.onesa.test", { product: "pasofi", clients: ["pasofi-web"] }],
      ["https://api.portal.onesa.test", { product: "portal", clients: ["intranet"] }],
    ]),
  };
  let identity = { iss: issuer, sub: "auth0|member", email: "member@onesa.test", email_verified: true };
  const provider = {
    authorize: async params => issuer + "authorize?" + new URLSearchParams(params),
    redeem: async () => identity,
  };
  const app = createApp(store, env, provider);
  const call = (path, method = "GET", body, headers = {}) =>
    app(new Request(origin + path, { method, headers, ...(body === undefined ? {} : { body }) }));
  async function returnFrom(path, query) {
    const start = await call(path);
    const state = new URL(start.headers.get("location")).searchParams.get("state");
    const flow = start.headers.getSetCookie()[0].split(";")[0];
    return call("/callback?" + new URLSearchParams({ state, ...query }), "GET", undefined, { cookie: flow });
  }
  async function signIn() {
    const done = await returnFrom("/login", { code: "fixture" });
    assert.equal(done.status, 303);
    const cookie = done.headers.getSetCookie().find(v => v.startsWith("__Host-onesa-session=")).split(";")[0];
    const html = await (await call("/account", "GET", undefined, { cookie })).text();
    return { cookie, html, csrf: html.match(/name="csrf" value="([^"]+)"/)[1] };
  }
  const setIdentity = value => { identity = value; };
  return { store, account, call, signIn, returnFrom, setIdentity, env };
}

test("Open links go to each product's start page, not its sign-up return page", async t => {
  const links = productLaunchLinks("https://account.onesa.eu");
  assert.equal(links.get(launchKey("portal", "admin")), "https://portal.onesa.eu/admin");
  assert.equal(links.get(launchKey("portal", "user")), "https://portal.onesa.eu/intranet");
  assert.equal(links.get(launchKey("pasofi", "user")), "https://pasofi.mobile.onesa.eu/");
  assert.equal(links.get(launchKey("factory", "user")), "https://factory.onesa.eu/#/login?signin=onesa");
  assert.equal(links.get(launchKey("factory", "admin")), "https://factory.onesa.eu/#/login?signin=onesa&returnTo=%23%2Fusers");
  assert.equal(productLaunchLinks("https://identity-staging.onesa.test").size, 0);
  for (const url of links.values()) {
    assert.equal(new URL(url).protocol, "https:");
    assert.doesNotMatch(url, /registration|registered/);
  }

  const f = await fixture(t, { productLinks: links, grants: [["farmer", "user"], ["pasofi", "customer"], ["portal", "administrator"]] });
  const { html } = await f.signIn();
  assert.match(html, /class="open-product" href="https:\/\/farmer\.onesa\.eu\/">Open Onesa Farmer</);
  assert.match(html, /href="https:\/\/pasofi\.mobile\.onesa\.eu\/">Open PasoFi</);
  assert.match(html, /href="https:\/\/portal\.onesa\.eu\/admin">Open Portal</);
  assert.doesNotMatch(html, /registration\/complete|account\/registered|registration=complete/);
  assert.match(html, /Approved · Customer/);
});

test("without a launch registry the reviewed return URL stays the Open link", async t => {
  const f = await fixture(t);
  const { html } = await f.signIn();
  assert.match(html, /href="https:\/\/farmer\.onesa\.eu\/auth\/registration\/complete">Open Onesa Farmer</);
});

test("sign-out is confirmed once on the signed-out page", async t => {
  const f = await fixture(t);
  const { cookie, csrf } = await f.signIn();
  const out = await f.call("/logout", "POST", new URLSearchParams({ csrf }), { cookie, origin });
  assert.equal(out.status, 303);
  const marker = out.headers.getSetCookie().find(v => v.startsWith("__Host-onesa-signed-out=1"));
  assert.ok(marker, "sign-out sets a short confirmation marker");
  assert.match(marker, /HttpOnly; SameSite=Lax; Max-Age=300/);
  const landing = await f.call("/account", "GET", undefined, { cookie: marker.split(";")[0] });
  assert.match(await landing.text(), /You’re signed out of your Onesa account on this device/);
  assert.ok(landing.headers.getSetCookie().some(v => v.startsWith("__Host-onesa-signed-out=;") && v.includes("Max-Age=0")));
  assert.doesNotMatch(await (await f.call("/account")).text(), /signed out of your Onesa account/);
});

test("the provider sign-out hand-off waits before showing its fallback link", async t => {
  const f = await fixture(t, { auth0LogoutEnabled: true });
  const { cookie, csrf } = await f.signIn();
  const out = await f.call("/logout", "POST", new URLSearchParams({ csrf }), { cookie, origin });
  const html = await out.text();
  assert.match(html, /Finishing sign-out/);
  assert.match(html, /<p class="fallback"><a class="primary" href="https:\/\/auth\.onesa\.test\/oidc\/logout\?/);
  assert.ok(out.headers.getSetCookie().some(v => v.startsWith("__Host-onesa-signed-out=1")));
});

test("sign-in problems explain themselves and always offer one next step", async t => {
  const f = await fixture(t);
  const outage = await f.returnFrom("/login", { error: "access_denied", error_description: "Onesa access is unavailable for this application." });
  const outageHtml = await outage.text();
  assert.equal(outage.status, 403);
  assert.match(outageHtml, /<h1>Sign-in is temporarily unavailable<\/h1>/);
  assert.match(outageHtml, /<p class="next"><a class="primary" href="\/login">Sign in again<\/a><\/p>/);

  const denied = await (await f.returnFrom("/login", { error: "access_denied", error_description: "other" })).text();
  assert.match(denied, /<h1>Access not approved<\/h1>/);
  assert.match(denied, /mailto:info@onesa\.eu/);
  assert.doesNotMatch(denied, /Onesa administrator|product role/);

  const unknown = await f.returnFrom("/login", { error: "surprise" });
  const unknownHtml = await unknown.text();
  assert.equal(unknown.status, 502);
  assert.match(unknownHtml, /reference <strong>[0-9A-F]{12}<\/strong>/);
  assert.match(unknownHtml, /Sign in again/);

  const expired = await f.call("/callback?state=" + "x".repeat(40) + "&code=abc");
  const expiredHtml = await expired.text();
  assert.equal(expired.status, 400);
  assert.match(expiredHtml, /<h1>Sign-in took too long<\/h1>/);
  assert.match(expiredHtml, /href="\/login">Sign in again/);

  const { cookie } = await f.signIn();
  for (const [path, status] of [["/access?product=nothing&role=administrator", 404], ["/admin?product=nothing", 404]]) {
    const response = await f.call(path, "GET", undefined, { cookie });
    assert.equal(response.status, status);
    const html = await response.text();
    assert.match(html, /<p>[^<]+<\/p>/, path + " explains itself");
    assert.match(html, /class="primary"/, path + " offers a next step");
  }
});

test("PasoFi customers are pointed to PasoFi support, not an Onesa administrator", async t => {
  const f = await fixture(t);
  f.setIdentity({ iss: issuer, sub: "auth0|member", email: "member@onesa.test", email_verified: false });
  const unverified = await f.returnFrom("/login?audience=user&product=pasofi&platform=web", { code: "fixture" });
  const page = await unverified.text();
  assert.equal(unverified.status, 403);
  assert.match(page, /<h1>Confirm your email<\/h1>/);
  assert.match(page, /PasoFi support: WhatsApp or call \+263 715 092 221/);
  assert.doesNotMatch(page, /Onesa Identity|Onesa administrator/);
});

test("account security shows whether an authenticator is set up", async t => {
  const f = await fixture(t);
  const { html } = await f.signIn();
  assert.match(html, /<h3>Authenticator app<\/h3><p><span class="status-pill status-none">Not set up<\/span>/);
  assert.match(html, /Set up an authenticator app<\/a>/);
  assert.match(html, />Email me a reset link</);
  f.store.run("INSERT INTO account_authenticators VALUES(?,?,?,?)", f.account.id, "sealed", 0, Date.now());
  const enrolled = await (await f.call("/account", "GET", undefined, { cookie: (await f.signIn()).cookie })).text();
  assert.match(enrolled, /status-active">Set up<\/span>/);
  assert.match(enrolled, /Test your authenticator<\/a>/);
});

test("expired PasoFi staff forms return to staff entry without continuing the old sign-in", async t => {
  const f = await fixture(t);
  const path = "/account/pasofi-authenticator";
  const begin = async state => {
    const started = await f.call("/internal/pasofi-authenticator/start", "POST", JSON.stringify({
      subject: "auth0|member", clientId: "pasofi-web", audience: "https://api.pasofi.onesa.test",
      continuation: "state", allowEnrollment: true,
    }), { authorization: "Bearer " + policyKey });
    assert.equal(started.status, 200);
    const { ticket } = await started.json();
    const bound = await f.call(path + "?" + new URLSearchParams({ ticket, state }));
    const cookie = bound.headers.getSetCookie()[0].split(";")[0];
    const html = await (await f.call(path, "GET", undefined, { cookie })).text();
    const csrf = html.match(/name="csrf" value="([^"]+)"/)[1];
    const actions = [...html.matchAll(/<form method="post" action="([^"]+)"/g)].map(match => match[1]);
    return { cookie, actions, csrf };
  };
  const setup = await begin("initial-pasofi-staff-state");
  const action = path + "?product=pasofi";
  assert.deepEqual(setup.actions, [action]);
  f.store.run("UPDATE pasofi_authenticator_flows SET expires=0");
  for (const cookie of [setup.cookie, ""]) {
    const response = await f.call(action, "POST", new URLSearchParams({ csrf: setup.csrf, code: "123456" }), { cookie, origin });
    assert.equal(response.status, 400);
    assert.equal(response.headers.has("location"), false);
    assert.equal(response.headers.has("set-cookie"), false);
    const html = await response.text();
    assert.ok(html.includes('href="https://pasofi.mobile.onesa.eu/admin">Back to PasoFi Staff</a>'));
    assert.doesNotMatch(html, /initial-pasofi-staff-state|123456|\/continue\?|name="csrf"|Authenticator setup key/);
  }
  f.store.run("INSERT INTO account_authenticators VALUES(?,?,?,?)", f.account.id, "sealed", 0, Date.now());
  const fresh = await begin("fresh-pasofi-staff-state");
  assert.notEqual(fresh.csrf, setup.csrf);
  assert.deepEqual(fresh.actions, [action, action], "both authenticator and backup forms retain the staff entry");
  const stale = await f.call(action, "POST", new URLSearchParams({ csrf: setup.csrf, code: "123456" }), { cookie: fresh.cookie, origin });
  assert.equal(stale.status, 403);
  assert.match(await stale.text(), /Back to PasoFi Staff/);
  const unknown = await f.call(path + "?product=other", "POST", "", { origin });
  assert.equal(unknown.status, 400);
  assert.doesNotMatch(await unknown.text(), /Back to PasoFi Staff/);
});

test("authenticator setup works on the phone that holds the app, and code pages say what to do when it's lost", async t => {
  const f = await fixture(t, { grants: [["portal", "administrator"]] });
  const startFlow = async state => {
    const started = await f.call("/internal/pasofi-authenticator/start", "POST", JSON.stringify({
      subject: "auth0|member", clientId: "intranet", audience: "https://api.portal.onesa.test",
      continuation: "state", allowEnrollment: true,
    }), { authorization: "Bearer " + policyKey, "content-type": "application/json" });
    assert.equal(started.status, 200);
    const { ticket } = await started.json();
    const bound = await f.call("/account/pasofi-authenticator?" + new URLSearchParams({ ticket, state }));
    const cookie = bound.headers.getSetCookie()[0].split(";")[0];
    return { cookie, html: await (await f.call("/account/pasofi-authenticator", "GET", undefined, { cookie })).text() };
  };
  const setup = await startFlow("state-from-the-provider-0001");
  const link = setup.html.match(/href="(otpauth:\/\/totp\/Onesa:[^"]+)">Add to authenticator app</)?.[1]?.replaceAll("&amp;", "&");
  assert.ok(link, "an app link is offered for setting up on this phone");
  const secret = new URL(link).searchParams.get("secret");
  assert.match(secret, /^[A-Z2-7]{32}$/);
  const grouped = setup.html.match(/aria-label="Authenticator setup key">([A-Z2-7 ]+)</)[1];
  assert.equal(grouped, secret.match(/.{4}/g).join(" "));
  assert.match(setup.html, /<ol class="authenticator-setup">/);
  assert.match(setup.html, /Google Authenticator, Microsoft Authenticator or 1Password/);
  assert.doesNotMatch(setup.html, /Lost your phone/);

  const bytes = []; let bits = 0, value = 0;
  for (const c of secret) {
    value = (value << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c); bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((value >> bits) & 255); }
  }
  const csrf = setup.html.match(/name="csrf" value="([^"]+)"/)[1];
  const code = authenticatorCode(Buffer.from(bytes), Math.floor(Date.now() / 30000));
  const verified = await f.call("/account/pasofi-authenticator", "POST", new URLSearchParams({ csrf, code }),
    { cookie: setup.cookie, origin });
  assert.equal(verified.status, 200);
  assert.match(await verified.text(), /Returning to Company Portal/);

  const challenge = await startFlow("state-from-the-provider-0002");
  assert.match(challenge.html, /<h1>Enter your authenticator code<\/h1>/);
  assert.match(challenge.html, /<summary>Lost your phone or authenticator app\?<\/summary>/);
  assert.match(challenge.html, /mailto:info@onesa\.eu/);
  const wrong = await f.call("/account/pasofi-authenticator", "POST",
    new URLSearchParams({ csrf: challenge.html.match(/name="csrf" value="([^"]+)"/)[1], code: "000000" }),
    { cookie: challenge.cookie, origin });
  assert.equal(wrong.status, 400);
  assert.match(await wrong.text(), /class="alert" role="alert">That code didn’t work|class="alert" role="alert">That code didn't work/);
});

test("the signed-out Account hero shows what you can do as icon cards, not a paragraph", async (t) => {
  const { call } = await fixture(t);
  const html = await (await call("/account")).text();
  assert.match(html, /<p>One Onesa account signs you in to every Onesa product\.<\/p><ul class="feature-cards">/);
  const cards = [...html.matchAll(/<li><span class="icon-tile" aria-hidden="true"><svg [^>]*aria-hidden="true">[\s\S]*?<\/svg><\/span>([^<]+)<\/li>/g)].map(m => m[1]);
  assert.deepEqual(cards, ["See every product you use", "Ask for access to more", "Keep your sign-in safe", "Delete your account"]);
  for (const line of cards) assert.ok(line.split(" ").length <= 6, line);
  assert.doesNotMatch(html, /manage your password and authenticator/);
  // Icons are inline, so the page still loads no images beyond the Onesa icon.
  assert.doesNotMatch(html, /<img(?![^>]*onesa-company-180)/);
});
