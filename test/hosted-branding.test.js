import test from "node:test";
import assert from "node:assert/strict";
import { syncBranding } from "../auth0/branding/sync.js";
import appNames from "../auth0/branding/app-names.json" with { type: "json" };
import copy from "../auth0/branding/text.json" with { type: "json" };
import theme from "../auth0/branding/theme.json" with { type: "json" };

function tenant(initialTheme, names = appNames.names) {
  let theme = initialTheme;
  const prompts = new Map();
  const clients = new Map(Object.entries(names));
  const writes = [];
  const request = async (path, method, body) => {
    if (method !== "GET") writes.push([method, path]);
    const client = /^\/clients\/([^?]+)/.exec(path)?.[1];
    if (client) {
      if (method === "GET") return clients.has(client) ? { client_id: client, name: clients.get(client) } : null;
      clients.set(client, body.name);
      return;
    }
    if (path === "/branding/themes/default") return structuredClone(theme);
    if (path.startsWith("/branding/themes")) {
      theme = { ...structuredClone(body), themeId: "test" };
      return;
    }
    if (method === "GET") return structuredClone(prompts.get(path) ?? {});
    prompts.set(path, structuredClone(body));
  };
  return { prompts, clients, writes, request, current: () => theme };
}

test("installs a new default theme and verifies both login flow types in both languages", async () => {
  const t = tenant(null);
  assert.equal((await syncBranding(t.request)).length, 13);
  assert.deepEqual(t.writes, []);
  await syncBranding(t.request, true);
  assert.deepEqual(t.writes[0], ["POST", "/branding/themes"]);
  assert.equal(t.prompts.get("/prompts/signup-id/custom-text/de")["signup-id"].title, "Konto für ${clientName} erstellen");
  assert.deepEqual(await syncBranding(t.request), []);
  assert.equal(t.prompts.get("/prompts/login-id/custom-text/en")["login-id"].description, "Enter your email to continue.");
  assert.equal(t.prompts.get("/prompts/signup-password/custom-text/en")["signup-password"].title, "Create your ${clientName} account");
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
  assert.equal(t.prompts.get(path).login.title, "Sign in to ${clientName}");
  assert.equal(t.prompts.get(path).login.forgotPasswordText, "Recover account");
  assert.equal(t.prompts.get(path).other.title, "Keep");
  assert.equal(t.prompts.get(path).login.description, "Enter your email and password.");
});

test("every sign-in and sign-up screen names the app, plainly, in English and German", () => {
  for (const language of ["en", "de"]) {
    for (const screen of ["login", "login-id", "login-password", "signup", "signup-id", "signup-password"]) {
      const text = copy[language][screen];
      assert.match(text.title, /\$\{clientName\}/, language + " " + screen);
      assert.match(text.pageTitle, /\| \$\{clientName\}$/, language + " " + screen);
      for (const value of Object.values(text))
        assert.doesNotMatch(value, /\bSSO\b|single sign|\$\{companyName\}|Onesa|Auth0|Identity/i, language + " " + screen);
    }
  }
  assert.equal(copy.en.login.title, "Sign in to ${clientName}");
  assert.equal(copy.en.signup.title, "Create your ${clientName} account");
  assert.equal(copy.de.login.title, "Bei ${clientName} anmelden");
});

test("application names read well in the titles, and a rename is applied once and saved first", async () => {
  for (const name of Object.values(appNames.names)) {
    assert.ok(name.length <= 24 && !/[|<>]/.test(name), name);
    // Each name is the product as people know it: "Onesa …" or PasoFi.
    assert.ok(/^(Onesa( [A-Z][A-Za-z]*| &)*|PasoFi)$/.test(name), name);
  }
  assert.equal(appNames.names.toAfd2aD67FIqdC87SkrXzt8zVkYRELH, "Onesa Mobile");
  // Every title reads as a sentence once the name is in it.
  for (const name of Object.values(appNames.names)) {
    for (const title of [copy.en.login.title, copy.en.signup.title, copy.de.login.title, copy.de.signup.title]) {
      const shown = title.replace("${clientName}", name);
      assert.doesNotMatch(shown, /\b(\w+) \1\b/i, shown);
      assert.doesNotMatch(shown, /Account account|Konto Konto/i, shown);
    }
  }
  const t = tenant({ ...theme, themeId: "test" }, { ...appNames.names, toAfd2aD67FIqdC87SkrXzt8zVkYRELH: "PasoFi & Onesa Mobile" });
  const saved = [];
  await syncBranding(t.request, true, (name, value) => saved.push([name, value]));
  assert.equal(t.clients.get("toAfd2aD67FIqdC87SkrXzt8zVkYRELH"), "Onesa Mobile");
  assert.deepEqual(saved.find(([name]) => name.startsWith("client-")),
    ["client-toAfd2aD67FIqdC87SkrXzt8zVkYRELH", { client_id: "toAfd2aD67FIqdC87SkrXzt8zVkYRELH", name: "PasoFi & Onesa Mobile" }]);
  assert.equal(t.writes.filter(([method, path]) => path.startsWith("/clients/")).length, 1);
  assert.deepEqual(await syncBranding(t.request), []);
});

test("the hosted sign-in logo is the company icon, which reads on the frozen template's light and dark pages", () => {
  // The dark-ink onesa [UG] lockup (served at /brand/v1/onesa-ug.svg) vanishes on the five
  // apps the frozen Free-plan template paints dark, so the theme keeps the boxed O icon.
  assert.equal(theme.widget.logo_url, "https://onesa.eu/brand/icons/v1/onesa-company-180.png");
  assert.equal(theme.widget.logo_height, 52);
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
  assert.match(current, /\{%- auth0:widget -%\}\n\{%- if onesa_show_staff == "yes" -%\}<p class="onesa-staff-link">\{\{ onesa_name \}\} staff\? <a rel="noreferrer" href="\{\{ onesa_staff \}\}">Staff sign-in<\/a><\/p>/);
  assert.match(current, /main\._widget\{min-height:calc\(100vh - 128px\)\}/);
  const id = "X5RLaFllkhATu8iAWBsNJTw2a7cSIk0u";
  const staffSignIn = "https://pasofi.mobile.onesa.eu/admin";
  const product = "pasofi";
  assert.equal(appNames.names[id], "PasoFi");
  assert.equal(current.split(staffSignIn).length - 1, 1);
  assert.deepEqual([...current.matchAll(/when "([^"]+)" -%\}\{%- assign onesa_show_staff = "yes"/g)].map(match => match[1]),
    ["login", "login-id", "login-password"]);
  for (const unsafe of ["javascript:alert(1)", "http://example.test/", 'https://example.test/"><script>',
    "https://example.test/{{x}}", "https://example.test/admin", staffSignIn + "?state=private", staffSignIn + "#token"])
    assert.throws(() => loginTemplate({ clients: { [id]: { product, staffSignIn: unsafe } } }), /Unsafe staff sign-in/);
  for (const clients of [
    { [id]: { product, shared: true, staffSignIn } },
    { [id]: { product: "farmer", staffSignIn } },
    { ["A".repeat(32)]: { product, staffSignIn } },
  ]) assert.throws(() => loginTemplate({ clients }), /Unsafe staff sign-in/);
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
