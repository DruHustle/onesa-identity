import test from "node:test";
import assert from "node:assert/strict";
import { accountProducts, openStore } from "../src/store.js";
import { createApp } from "../src/web.js";
import { brandedProducts, productBrand, withBrandScope } from "../src/brands.js";
import appNames from "../auth0/branding/app-names.json" with { type: "json" };
import clients from "../auth0/branding/clients.json" with { type: "json" };
import { emailLook, emailTemplates } from "../auth0/branding/emails.js";

const env = { origin: "https://account.onesa.test", issuer: "https://auth.onesa.test/", clientId: "c", policyKey: "k",
  connection: "x", resources: new Map(), registrationReturns: new Map() };
const app = createApp(openStore(":memory:"), env, {});
const render = path => withBrandScope(async () => (await app(new Request(env.origin + path))).text());
const header = html => html.match(/<header>[\s\S]*?<\/header>/)[0];

const luminance = hex => {
  const [r, g, b] = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map(c => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const contrast = (a, b) => { const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };

test("Account pages with no product show the company lockup: onesa with the boxed UG, no mark", async () => {
  for (const path of ["/", "/account", "/delete-account"]) {
    const top = header(await render(path));
    assert.match(top, /<a href="\/account" class="lockup" aria-label="Onesa UG"><span class="lockup-text" aria-hidden="true">onesa<span class="lockup-ug">UG<\/span><\/span><\/a>/, path);
    assert.doesNotMatch(top, /<img|brand-mark|lockup-product|brand-name|<small>/, path);
  }
  // A product context keeps that product's lockup.
  assert.match(header(await render("/delete-account?product=pasofi")), /aria-label="Onesa PasoFi">[\s\S]*lockup-product">pasofi</);
});

test("pages in a product's context show that product's name, and Company Portal shows onesa UG", async () => {
  const farmer = header(await render("/access?product=farmer&role=administrator"));
  assert.match(farmer, /aria-label="Onesa Farmer"><span class="brand-mark" aria-hidden="true"><svg [^>]+><path d="M20 4C10 3 4 7 4 13/);
  assert.match(farmer, />onesa<span class="lockup-product">farmer<\/span>/);
  assert.match(header(await render("/access?product=pasofi&role=agent")), /aria-label="Onesa PasoFi">[\s\S]*>onesa<span class="lockup-product">pasofi</);
  const portal = header(await render("/access?product=portal&role=administrator"));
  assert.match(portal, /aria-label="Onesa UG"><span class="lockup-text" aria-hidden="true">onesa<span class="lockup-ug">UG<\/span>/);
  assert.doesNotMatch(portal, /brand-mark|lockup-product/);
});

test("Onesa AI is consistent in account pages, access requests, hosted prompts and emails", async () => {
  const [clientId, client] = Object.entries(clients.clients).find(([, entry]) => entry.product === "ai");
  assert.equal(client.label, "Onesa AI");
  assert.equal(appNames.names[clientId], "Onesa AI");
  assert.equal(accountProducts.get("ai").name, "Onesa AI");
  const ai = header(await render("/access?product=ai&role=administrator"));
  assert.match(ai, /aria-label="Onesa AI"/);
  assert.match(ai, /class="lockup-product">ai<\/span>/);
  assert.equal(emailLook("ai").name, "Onesa AI");
  assert.equal(emailLook("ai").word, "ai");
});

test("Onesa Factory and Onesa Logistics show their own icons: the factory and the truck", async () => {
  const factory = header(await render("/access?product=factory&role=administrator"));
  assert.match(factory, /aria-label="Onesa Factory"><span class="brand-mark" aria-hidden="true"><svg [^>]+><path d="M2 20a2 2 0 0 0 2 2h16/);
  assert.match(factory, />onesa<span class="lockup-product">factory<\/span>/);
  const logistics = header(await render("/access?product=logistics&role=administrator"));
  assert.match(logistics, /aria-label="Onesa Logistics"><span class="brand-mark" aria-hidden="true"><svg [^>]+><path d="M14 18V6a2 2 0 0 0-2-2H4/);
  assert.match(logistics, />onesa<span class="lockup-product">logistics<\/span>/);
  for (const product of ["farmer", "factory", "logistics"]) assert.doesNotMatch(productBrand(product).name, /Smart/);
});

test("every product name is lowercase without Onesa, and its tint passes AA on its header", () => {
  const onesa = { word: "account", wordInk: "#0B725E", headerBg: "#F5F8F7" };
  for (const [product, brand] of [["onesa", onesa], ...brandedProducts().map(p => [p, productBrand(p)])]) {
    if (brand.lockup === "ug") continue;
    assert.equal(brand.word, brand.word.toLowerCase(), product);
    assert.doesNotMatch(brand.word, /onesa/, product);
    assert.ok(contrast(brand.wordInk, brand.headerBg) >= 4.5,
      product + " " + brand.wordInk + " on " + brand.headerBg + " is " + contrast(brand.wordInk, brand.headerBg).toFixed(2));
  }
});

test("account emails carry the lockup as text, without the old tagline", () => {
  for (const t of emailTemplates()) {
    assert.match(t.body, /letter-spacing:-0\.03em;white-space:nowrap">onesa/);
    assert.match(t.body, /color:\{\{ e_wordInk \}\}">\{\{ e_word \}\}<\/span>/);
    assert.match(t.body, />UG<\/span>/);
    assert.doesNotMatch(t.body, /e_label/);
  }
  // Emails with no product (shared clients) carry the company lockup, like the Account pages.
  const look = emailLook(null);
  assert.equal(look.lockup, "ug");
  assert.equal(look.word, "");
  assert.equal(emailLook("farmer").lockup, "product");
});

test("the boxed UG matches the main Onesa logo: 2.22 by 1.8 of 6px-minimum letters, on the baseline", async () => {
  const html = await render("/access?product=portal&role=administrator");
  const rule = html.match(/\.lockup-ug \{[^}]*\}/)[0];
  for (const part of ["width: 2.22em", "height: 1.8em", "font-size: max(.14em, .375rem)", "border: max(1px, .13em) solid currentColor", "vertical-align: baseline", "overflow: hidden"])
    assert.ok(rule.includes(part), part);
  const email = emailTemplates()[0].body;
  assert.match(email, /width:14px;height:11px;[^"]*border:1px solid \{\{ e_headerInk \}\};font-size:6px;[^"]*">UG<\/span>/);
});

test("Onesa Mobile pages show Mobile's own three-bar mark on its deep-green tile", async () => {
  const html = await render("/access?product=mobile&role=administrator");
  assert.match(header(html), /aria-label="Onesa Mobile"><span class="brand-mark brand-mark-full" aria-hidden="true"><svg viewBox="0 0 64 64" fill="currentColor"[^>]*><g transform="translate\(20\.188 17\) skewX\(-12\)">(<rect [^>]*\/>){3}<\/g><\/svg><\/span>/);
  assert.match(html, /--mark-bg: #103C35;/);
  // Other products keep their tile in their accent colour.
  assert.match(await render("/access?product=farmer&role=administrator"), /--mark-bg: #00703C;/);
});

test("hosted sign-in taglines use each product's own line, not a job description", () => {
  assert.equal(productBrand("farmer").label, "From first rains to market day");
  assert.equal(productBrand("factory").label, "Your factory floor, in sharp focus");
  assert.equal(productBrand("logistics").label, "Keep every delivery on course");
  assert.equal(productBrand("pasofi").label, "An Onesa Mobile product");
  assert.equal(productBrand("drone").label, "Intelligent delivery. Beyond roads.");
  assert.equal(productBrand("security").label, "See what matters. Act with confidence.");
  for (const product of brandedProducts()) assert.doesNotMatch(productBrand(product).label, /operations|Control plane|Zimbabwe/i, product);
});

test("the company lockup image for the hosted sign-in is served from a versioned, cacheable path", async () => {
  const { companyLockupPath } = await import("../src/web.js");
  assert.equal(companyLockupPath, "/brand/v1/onesa-ug.svg");
  const response = await app(new Request(env.origin + companyLockupPath));
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("content-type"), "image/svg+xml; charset=utf-8");
  assert.equal(response.headers.get("cache-control"), "public, max-age=86400, no-transform");
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  const svg = await response.text();
  assert.match(svg, /^<svg xmlns="http:\/\/www.w3.org\/2000\/svg"[^>]*role="img" aria-label="Onesa UG">/);
  assert.match(svg, />onesa<\/text>/);
  assert.match(svg, />UG<\/text>/);
  // An image only: no script, link, style sheet or outside reference.
  assert.doesNotMatch(svg, /<script|<foreignObject|<a |href=|url\(|@import|on[a-z]+=/i);
  // The wordmark uses the company ink, which reads on the page background.
  assert.match(svg, /fill="#102B29"/);
  assert.ok(contrast("#102B29", "#F5F8F7") >= 4.5);
  // Other pages keep no-store, and a POST is not served.
  assert.equal((await app(new Request(env.origin + "/delete-account"))).headers.get("cache-control"), "no-store, no-transform");
  assert.notEqual((await app(new Request(env.origin + companyLockupPath, { method: "POST" }))).status, 200);
});
