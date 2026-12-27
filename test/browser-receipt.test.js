import test from "node:test";
import assert from "node:assert/strict";
import { accountAuthenticator } from "../src/authenticator.js";
import { digest } from "../src/store.js";
import { ns, origin, signInWorld } from "./sign-in-world.js";

const portal = "https://api.portal.onesa.test", pasofi = "https://api.pasofi.onesa.test", drone = "https://api.drone.onesa.test";
const mfa = "http://schemas.openid.net/pape/policies/2007/06/multi-factor";

function world(t) {
  const w = signInWorld(t, {
    [portal]: { product: "portal", clients: ["portal-web"] },
    [pasofi]: { product: "pasofi", clients: ["pasofi-web"] },
    [drone]: { product: "drone", clients: ["drone-web"] },
  });
  const admin = w.person("auth0|admin", { portal: "administrator", pasofi: "administrator", drone: "administrator" });
  const products = {
    portal: { who: admin, client: "portal-web", audience: portal, acr: [mfa], session: "session-in-the-portal-browser" },
    pasofi: { who: admin, client: "pasofi-web", audience: pasofi, acr: [mfa], query: { max_age: "300" }, session: "session-in-the-staff-browser" },
    drone: { who: admin, client: "drone-web", audience: drone, session: "session-in-the-drone-browser" },
  };
  return { ...w, admin, products };
}
const refused = answer => {
  assert.equal(answer.denials.length, 1);
  assert.deepEqual(answer.claims, {});
};

for (const product of ["portal", "pasofi", "drone"])
  test("a " + product + " sign-in finishes only in the browser that did the code step", async t => {
    const w = world(t), at = w.products[product];
    // First set-up. The page's browser gets a receipt; the database only its hash.
    const first = await w.begin(at);
    const setup = await w.enter(await w.open(first));
    assert.match(setup.back.receipt, /^[\w-]{43}$/);
    assert.equal(setup.back.state, first.state);
    const row = w.store.one("SELECT * FROM pasofi_authenticator_flows");
    assert.equal(row.receipt_hash, digest(setup.back.receipt));
    assert.ok(!JSON.stringify(row).includes(setup.back.receipt));
    // Whoever started this sign-in elsewhere knows its state, but no receipt.
    refused(await first.finish());
    for (const wrong of ["", "R".repeat(43), setup.back.receipt.toLowerCase(), setup.back.receipt + "A", [setup.back.receipt], row.receipt_hash])
      refused(await first.finish(wrong));
    // Those tries use nothing up: the right browser still finishes, once.
    const done = await first.finish(setup.back.receipt);
    assert.deepEqual(done.denials, []);
    assert.ok(done.claims[ns + "mfa_time"]);
    refused(await first.finish(setup.back.receipt));

    // A typed code and a backup code. A receipt never fits another sign-in.
    const [backup] = accountAuthenticator(w.store, Buffer.alloc(32, 7)).createBackupCodes(w.admin.id, Date.now());
    let previous = setup.back.receipt;
    for (const code of [undefined, backup]) {
      const next = await w.begin({ ...at, session: "another-session-of-this-person" + (code ?? "") });
      const { back } = await w.enter(await w.open(next), { code });
      refused(await next.finish());
      refused(await next.finish(previous));
      assert.deepEqual((await next.finish(back.receipt)).denials, []);
      previous = back.receipt;
    }
  });

test("a trusted browser sent to somebody else's sign-in gives them nothing", async t => {
  const w = world(t);
  for (const product of ["portal", "pasofi", "drone"]) {
    const at = { ...w.products[product], session: "first-session-" + product };
    await w.signIn(at);
    const { trusted } = await w.signIn({ ...at, session: "second-session-" + product }, { trust: true });
    // Someone who only knows the password starts a sign-in and sends its
    // address to the administrator, whose browser finishes it without a code.
    const attack = await w.begin({ ...at, session: "session-in-the-attackers-browser" });
    const lured = await w.open(attack, trusted);
    assert.match(lured.html, /You trusted this browser/);
    assert.ok(lured.back.receipt);
    refused(await attack.finish());
    assert.equal(w.store.one("SELECT count(*) AS n FROM staff_factor_sessions WHERE session_hash=?",
      digest("auth0-session:session-in-the-attackers-browser")).n, 0, "and no code is remembered for them");
    // The administrator's own sign-in in that browser works as before.
    const own = await w.begin({ ...at, session: "third-session-" + product });
    const { back } = await w.open(own, trusted);
    assert.deepEqual((await own.finish(back.receipt)).denials, []);
  }
});

test("a rule that does not know the receipt still signs people in, and so do sign-ins already under way", async t => {
  const w = world(t), at = w.products.portal;
  const service = (phase, values) => w.call("/internal/pasofi-authenticator/" + phase, "POST", JSON.stringify({
    subject: w.admin.subject, clientId: at.client, audience: at.audience, continuation: "state", ...values,
  }), { authorization: "Bearer controlled-test-key" });
  // The rule before this change: it asks for nothing and passes nothing on.
  for (const bindBrowser of [undefined, false, "true", 1]) {
    const state = "state-of-an-older-rule-" + bindBrowser;
    const { ticket } = await (await service("start", { allowEnrollment: true, bindBrowser })).json();
    const page = await w.enter(await w.open({ who: w.admin, address: "/account/pasofi-authenticator?" + new URLSearchParams({ ticket, state }) }));
    assert.deepEqual(page.back, { state, receipt: undefined });
    assert.equal((await service("finish", { state })).status, 200);
  }
  // Started by the older rule, finished by the new one.
  const under = await w.begin(at);
  w.store.run("UPDATE pasofi_authenticator_flows SET browser_bound=0");
  const page = await w.enter(await w.open(under));
  assert.equal(page.back.receipt, undefined);
  assert.deepEqual((await under.finish()).denials, []);
  // A receipt of the wrong form is refused before anything is looked up.
  for (const browserReceipt of ["short", 7, null, ["R".repeat(43)]])
    assert.equal((await service("finish", { state: under.state, browserReceipt })).status, 403);
});

test("the receipt counts wherever Auth0 puts the parameters of its /continue address", async t => {
  const w = world(t), at = w.products.portal;
  for (const place of [
    (state, receipt) => ({ query: { state, onesa_browser_receipt: receipt }, body: {} }),
    (state, receipt) => ({ query: {}, body: { state, onesa_browser_receipt: receipt } }),
    (state, receipt) => ({ query: { state, onesa_browser_receipt: receipt }, body: { state, onesa_browser_receipt: receipt } }),
    (state, receipt) => ({ query: { state }, body: { onesa_browser_receipt: receipt } }),
  ]) {
    const next = await w.begin({ ...at, session: undefined });
    const { back } = await w.enter(await w.open(next));
    refused(await next.finish(undefined, { request: place(next.state, "R".repeat(43)) }));
    assert.deepEqual((await next.finish(undefined, { request: place(next.state, back.receipt) })).denials, []);
  }
});

const role = (product, name, status) => w => w.admin.change({ kind: "grant", product, role: name, status });
const inAccount = (w, path, values = {}) => {
  w.store.run("INSERT INTO sessions VALUES(?,?,'csrf',?,?)", digest("account-cookie"), w.admin.id, Date.now() + 600000, Date.now());
  return w.call(path, "POST", new URLSearchParams({ csrf: "csrf", ...values }).toString(),
    { cookie: "__Host-onesa-session=account-cookie", origin });
};
for (const [name, withdraw, restore] of [
  ["a suspended account that is restored", w => w.admin.change({ kind: "status", status: "suspended" }),
    w => w.admin.change({ kind: "status", status: "active" })],
  ["a role that is removed and given back", role("drone", "administrator", "revoked"), role("drone", "administrator", "active")],
  ["a replaced authenticator", w => w.store.run("UPDATE account_authenticators SET ciphertext='another' WHERE id=?", w.admin.id)],
  ["a removed trusted browser", w => inAccount(w, "/account/trusted-browsers/remove",
    { browser: w.store.one("SELECT ref FROM trusted_browsers WHERE id=?", w.admin.id).ref })],
  ["Sign out everywhere", w => inAccount(w, "/account/sign-out-everywhere")],
]) test(name + " ends a code step that is verified but not yet finished", async t => {
  const w = world(t), at = w.products.drone;
  const other = w.person("auth0|other", { drone: "administrator" });
  await w.signIn(at);
  const { trusted } = await w.signIn({ ...at, session: "second-session" }, { trust: true });
  // Whoever holds the trusted browser lets it do the step, but waits with
  // the way back to Auth0. Somebody else is in the middle of a sign-in too.
  const held = await w.begin({ ...at, session: "session-of-the-held-sign-in" }), { back } = await w.open(held, trusted);
  assert.ok(back.receipt);
  const theirs = await w.begin({ ...at, who: other, session: "session-of-the-other" });
  const step = await w.enter(await w.open(theirs));
  const waiting = await w.begin({ ...at, session: "session-without-a-code-yet" });
  assert.ok(waiting.address);
  const answer = await withdraw(w);
  if (answer instanceof Response) assert.equal(answer.status, 303);
  assert.deepEqual(w.store.all("SELECT id FROM pasofi_authenticator_flows WHERE verified_at IS NOT NULL").map(row => row.id), [other.id]);
  assert.equal(w.store.one("SELECT count(*) AS n FROM pasofi_authenticator_flows WHERE verified_at IS NULL").n, 1, "a step without a code stays");
  restore?.(w);
  refused(await held.finish(back.receipt));
  assert.equal(w.store.one("SELECT count(*) AS n FROM staff_factor_sessions WHERE session_hash=?",
    digest("auth0-session:session-of-the-held-sign-in")).n, 0, "no code is remembered for it");
  assert.deepEqual((await theirs.finish(step.back.receipt)).denials, [], "nobody else is affected");
});
