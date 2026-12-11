import test from "node:test";
import assert from "node:assert/strict";
import { syncBranding } from "../auth0/branding/sync.js";

function tenant(initialTheme) {
  let theme = initialTheme;
  const prompts = new Map();
  const writes = [];
  const request = async (path, method, body) => {
    if (method !== "GET") writes.push([method, path]);
    if (path === "/branding/themes/default") return structuredClone(theme);
    if (path.startsWith("/branding/themes")) {
      theme = { ...structuredClone(body), themeId: "test" };
      return;
    }
    if (method === "GET") return structuredClone(prompts.get(path) ?? {});
    prompts.set(path, structuredClone(body));
  };
  return { prompts, writes, request, current: () => theme };
}

test("installs a new default theme and verifies both login flow types in both languages", async () => {
  const t = tenant(null);
  assert.equal((await syncBranding(t.request)).length, 13);
  assert.deepEqual(t.writes, []);
  await syncBranding(t.request, true);
  assert.deepEqual(t.writes[0], ["POST", "/branding/themes"]);
  assert.equal(t.prompts.get("/prompts/signup-id/custom-text/de")["signup-id"].title, "Konto erstellen");
  assert.deepEqual(await syncBranding(t.request), []);
  assert.equal(t.prompts.get("/prompts/login-id/custom-text/en")["login-id"].description, "Enter your email to continue.");
  assert.equal(t.prompts.get("/prompts/signup-password/custom-text/en")["signup-password"].title, "Choose a password");
  const count = t.writes.length;
  await syncBranding(t.request, true);
  assert.equal(t.writes.length, count);
});

test("preserves unmanaged tenant fields and unrelated localized prompt overrides", async () => {
  const t = tenant({ themeId: "test", widget: { extra: true }, fonts: { font_url: "https://example.org/font.woff2" } });
  const path = "/prompts/login/custom-text/en";
  t.prompts.set(path, { login: { forgotPasswordText: "Recover account" }, other: { title: "Keep" } });
  await syncBranding(t.request, true);
  assert.deepEqual(t.writes[0], ["PATCH", "/branding/themes/test"]);
  assert.equal(t.current().widget.extra, true);
  assert.equal(t.current().fonts.font_url, "https://example.org/font.woff2");
  assert.equal(t.prompts.get(path).login.title, "Sign in");
  assert.equal(t.prompts.get(path).login.forgotPasswordText, "Recover account");
  assert.equal(t.prompts.get(path).other.title, "Keep");
  assert.equal(t.prompts.get(path).login.description, "Enter your email and password.");
});

test("the hosted sign-in template is generated from the product palettes and stays within Auth0 limits", async () => {
  const { readFileSync } = await import("node:fs");
  const { loginTemplate, templateFile } = await import("../auth0/branding/template.js");
  const current = readFileSync(templateFile, "utf8");
  assert.equal(current, loginTemplate(), "run node auth0/branding/template.js --write");
  assert.ok(Buffer.byteLength(current) < 100 * 1024);
  assert.equal(current.match(/\{%- auth0:head -%\}/g).length, 1);
  assert.equal(current.match(/\{%- auth0:widget -%\}/g).length, 1);
  // A custom template must set the page title itself.
  assert.match(current, /<title>\{\{ prompt\.screen\.texts\.pageTitle \}\}<\/title>/);
  // Request-supplied product names only select among fixed looks; they are never printed.
  assert.doesNotMatch(current, /\{\{[^}]*transaction/);
  assert.match(current, /\{%- case transaction\.params\.ext-onesa-product -%\}/);
  assert.match(current, /--primary-color:#0070F2/);
});

test("the hosted sign-in template refuses unknown products and unsafe text", async () => {
  const { loginTemplate } = await import("../auth0/branding/template.js");
  const id = "A".repeat(32);
  assert.throws(() => loginTemplate({ clients: { [id]: { product: "unknown" } } }), /Unknown product/);
  assert.throws(() => loginTemplate({ clients: { short: { product: "pasofi" } } }), /Invalid client ID/);
  assert.throws(() => loginTemplate({ clients: { [id]: { product: "pasofi", name: '"}}{%' } } }), /Unsafe header text/);
  assert.match(loginTemplate({ clients: { [id]: { product: "farmer" } } }), new RegExp('when "' + id + '" -%\\}\\{%- assign onesa_app = "farmer"'));
});

test("staff who land on PasoFi's customer sign-in get a link to staff sign-in", async () => {
  const { loginTemplate } = await import("../auth0/branding/template.js");
  const current = loginTemplate();
  // Only PasoFi's customer-only client carries it; the shared staff client does not.
  assert.match(current, /when "X5RLaFllkhATu8iAWBsNJTw2a7cSIk0u" -%\}[^\n]*assign onesa_staff = "https:\/\/pasofi\.mobile\.onesa\.eu\/admin"/);
  assert.doesNotMatch(current, /when "toAfd2aD67FIqdC87SkrXzt8zVkYRELH" -%\}[^\n]*onesa_staff/);
  // Shown on sign-in screens only, under the form, with room left for it.
  assert.match(current, /\{%- case prompt\.name -%\}\{%- when "login" -%\}\{%- assign onesa_show_staff = "yes" -%\}\{%- when "login-id" -%\}/);
  assert.doesNotMatch(current, /when "signup/);
  assert.match(current, /\{%- auth0:widget -%\}\n\{%- if onesa_show_staff == "yes" -%\}<p class="onesa-staff-link">\{\{ onesa_name \}\} staff\? <a href="\{\{ onesa_staff \}\}">Staff sign-in<\/a><\/p>/);
  assert.match(current, /main\._widget\{min-height:calc\(100vh - 128px\)\}/);
  const id = "A".repeat(32);
  for (const unsafe of ["javascript:alert(1)", "http://example.test/", 'https://example.test/"><script>', "https://example.test/{{x}}"])
    assert.throws(() => loginTemplate({ clients: { [id]: { product: "pasofi", staffSignIn: unsafe } } }), /Unsafe staff sign-in URL/);
});

test("the focused field label stays readable on every hosted sign-in look", async () => {
  const { readFileSync } = await import("node:fs");
  const { contrast, loginTemplate } = await import("../auth0/branding/template.js");
  const looks = [...loginTemplate().matchAll(/--base-focus-color:(#[0-9A-F]{6});[^}]*--widget-background-color:(#[0-9A-F]{6})/gi)];
  assert.ok(looks.length >= 10);
  for (const [, focus, surface] of looks)
    assert.ok(contrast(focus, surface) >= 4.5, focus + " on " + surface);
  // Farmer's yellow focus ring would make its focused label nearly invisible on white.
  assert.doesNotMatch(loginTemplate(), /--base-focus-color:#F6CB70/);
  const theme = JSON.parse(readFileSync(new URL("../auth0/branding/theme.json", import.meta.url), "utf8"));
  assert.ok(contrast(theme.colors.base_focus_color, theme.colors.widget_background) >= 4.5);
});
