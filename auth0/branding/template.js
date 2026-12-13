// PARKED on Auth0's Free plan (the template endpoint answers 402; the frozen
// trial template remains live as recorded on 2026-12-12, see README.md).
// Builds the Universal Login page template (auth.onesa.eu) so the hosted
// sign-in wears the look of the app a person came from, using the same
// palettes as the Account pages (src/brands.js). Auth0 tells the template
// which application started the transaction (application.id); clients.json
// maps each product's Auth0 client IDs to that product. Clients that are not
// listed, including the shared native client, keep the tenant's Onesa theme.
//
//   node auth0/branding/template.js           # print the template
//   node auth0/branding/template.js --check   # exit 1 if universal-login.liquid is stale
//   node auth0/branding/template.js --write   # regenerate universal-login.liquid
import { readFileSync, writeFileSync } from "node:fs";
import { brandedProducts, productBrand } from "../../src/brands.js";
import clients from "./clients.json" with { type: "json" };

export const templateFile = new URL("./universal-login.liquid", import.meta.url);
const clientId = /^[A-Za-z0-9_-]{16,128}$/;
const css = (value) => {
  if (/[<>{}]|\/\*|@import|url\(/i.test(String(value))) throw Error("Unsafe style value " + JSON.stringify(value));
  return String(value);
};
// Header text is emitted through Liquid, which may or may not escape it, so it
// must contain nothing that needs escaping in HTML or in a Liquid string.
const text = (value) => {
  if (/[<>"'{}%\\]/.test(String(value))) throw Error("Unsafe header text " + JSON.stringify(value));
  return String(value);
};
const productParam = /^[a-z][a-z-]{0,27}$/;
// Never take a destination from the sign-in request or a shared client.
// The link is a fixed entry point. Do not forward the customer transaction.
function staffUrl(id, client) {
  if (id !== "X5RLaFllkhATu8iAWBsNJTw2a7cSIk0u" || client.shared || client.product !== "pasofi" ||
      client.staffSignIn !== "https://pasofi.mobile.onesa.eu/admin")
    throw Error("Unsafe staff sign-in URL or client");
  return client.staffSignIn;
}
// Sign-in screens only: not sign-up, password reset or email verification.
const signInPrompts = ["login", "login-id", "login-password"];

const luminance = (hex) => {
  const match = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!match) return null;
  const [r, g, b] = [0, 2, 4].map((i) => {
    const c = parseInt(match[1].slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
export const contrast = (a, b) => {
  const [x, y] = [luminance(a), luminance(b)];
  if (x === null || y === null) return 0;
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
};
// Auth0 also paints the focused field's floating label in the focus colour,
// so it must read as text on the form (4.5:1). An app's focus ring colour
// (Farmer's yellow) can fail that; then the link or accent colour is used.
export function loginFocus(b) {
  return [b.focus, b.link, b.accent].find((colour) => contrast(colour, b.surface) >= 4.5) ?? b.link;
}

/** Auth0's theme variables (defined on :root by auth0:head) mapped from a product palette. */
function variables(b) {
  return {
    "--primary-color": b.accent, "--button-font-color": b.onAccent, "--base-focus-color": loginFocus(b),
    "--base-hover-color": b.accentHover, "--link-color": b.link, "--page-background-color": b.bg,
    "--widget-background-color": b.surface, "--box-border-color": b.line, "--border-default-color": b.field,
    "--font-default-color": b.ink, "--title-font-color": b.heading, "--font-light-color": b.muted,
    "--input-background-color": b.surface, "--input-border-color": b.field, "--input-text-color": b.ink,
    "--icon-default-color": b.muted, "--secondary-button-border-color": b.field,
    "--secondary-button-text-color": b.heading, "--button-border-radius": b.radius,
  };
}

// Products whose customers have their own login see only the product's name:
// the tenant (Onesa) logo above the form is hidden on their pages.
const ownLogin = new Set(["pasofi"]);

function productStyle(b, product) {
  const vars = Object.entries(variables(b)).map(([k, v]) => `${k}:${css(v)}`).join(";");
  return `<style>:root,.af-custom-form-container .af-form{${vars}}` +
    (ownLogin.has(product) ? "#prompt-logo-center{display:none}" : "") +
    `body{background-color:${css(b.bg)};font-family:${css(b.font)};padding-top:64px}` +
    `.onesa-app-bar{background:${css(b.headerBg)};color:${css(b.headerInk)};border-bottom:1px solid ${css(b.headerLine)}}` +
    (b.labelInk ? `.onesa-app-bar .onesa-app-label{color:${css(b.labelInk)};opacity:1}` : "") + "</style>";
}

export function loginTemplate(config = clients) {
  const entries = Object.entries(config.clients ?? {});
  const used = new Set(), cases = [];
  for (const [id, client] of entries) {
    if (!clientId.test(id)) throw Error("Invalid client ID " + JSON.stringify(id));
    if (client.product !== undefined && !productBrand(client.product)) throw Error("Unknown product " + client.product);
    if (client.product) used.add(client.product);
    cases.push(`{%- when "${id}" -%}` +
      (client.product ? `{%- assign onesa_app = "${client.product}" -%}` : "") +
      (client.name ? `{%- assign onesa_name = "${text(client.name)}" -%}` : "") +
      (client.shared ? '{%- assign onesa_shared = "yes" -%}' : "") +
      (client.staffSignIn !== undefined ? `{%- assign onesa_staff = "${staffUrl(id, client)}" -%}` : ""));
  }
  // Shared applications learn the product from the request; only known products are accepted.
  const offered = brandedProducts().filter((product) => productParam.test(product));
  for (const product of offered) used.add(product);
  const looks = [...used].sort().map((product) => {
    const b = productBrand(product);
    return `{%- when "${product}" -%}${productStyle(b, product)}` +
      `{%- if onesa_name == "" -%}{%- assign onesa_name = "${text(b.name)}" -%}{%- endif -%}` +
      `{%- assign onesa_label = "${text(b.label)}" -%}`;
  });
  const shared = "<style>.onesa-app-bar{position:fixed;top:0;left:0;right:0;z-index:1;display:flex;flex-direction:column;" +
    "justify-content:center;min-height:56px;padding:4px 20px;box-sizing:border-box;line-height:1.25}" +
    ".onesa-app-name{font-weight:700;font-size:16px}.onesa-app-label{font-size:12px;opacity:.85}</style>";
  return [
    "<!DOCTYPE html>",
    "{%- comment -%}Generated by auth0/branding/template.js from src/brands.js and clients.json. Do not edit by hand.{%- endcomment -%}",
    '{%- assign resolved_dir = dir | default: "auto" -%}',
    '{%- assign onesa_app = "" -%}{%- assign onesa_name = "" -%}{%- assign onesa_label = "" -%}{%- assign onesa_shared = "" -%}{%- assign onesa_staff = "" -%}',
    "{%- case application.id -%}", ...cases, "{%- endcase -%}",
    '{%- if onesa_shared == "yes" -%}',
    "{%- case transaction.params.ext-onesa-product -%}",
    ...offered.map((product) => `{%- when "${product}" -%}{%- assign onesa_app = "${product}" -%}{%- assign onesa_name = "" -%}`),
    "{%- endcase -%}",
    "{%- endif -%}",
    // Staff who land on a customer-only sign-in page get a way to the staff one.
    '{%- assign onesa_show_staff = "" -%}',
    '{%- if onesa_staff != "" and onesa_app != "" -%}{%- case prompt.name -%}' +
      signInPrompts.map((name) => `{%- when "${name}" -%}{%- assign onesa_show_staff = "yes" -%}`).join("") + "{%- endcase -%}{%- endif -%}",
    '<html lang="{{locale}}" dir="{{resolved_dir}}">',
    "<head>",
    "{%- auth0:head -%}",
    "<title>{{ prompt.screen.texts.pageTitle }}</title>",
    "{%- case onesa_app -%}", ...looks, "{%- endcase -%}",
    '{%- if onesa_app != "" -%}' + shared + "{%- endif -%}",
    // The form area fills the screen; leave room under it for the staff link.
    '{%- if onesa_show_staff == "yes" -%}<style>body._widget-auto-layout main._widget{min-height:calc(100vh - 128px)}' +
      ".onesa-staff-link{margin:16px 20px 28px;text-align:center;font-size:14px;line-height:20px;color:var(--font-light-color)}" +
      ".onesa-staff-link a{color:var(--link-color);font-weight:600}</style>{%- endif -%}",
    "</head>",
    '<body class="_widget-auto-layout">',
    '{%- if onesa_app != "" -%}<header class="onesa-app-bar"><span class="onesa-app-name">{{ onesa_name }}</span>' +
      '{%- if onesa_label != "" -%}<span class="onesa-app-label">{{ onesa_label }}</span>{%- endif -%}</header>{%- endif -%}',
    "{%- auth0:widget -%}",
    '{%- if onesa_show_staff == "yes" -%}<p class="onesa-staff-link">{{ onesa_name }} staff? <a rel="noreferrer" href="{{ onesa_staff }}">Staff sign-in</a></p>{%- endif -%}',
    "</body>",
    "</html>",
    "",
  ].join("\n");
}

if (import.meta.main) {
  const mode = process.argv[2];
  const next = loginTemplate();
  if (mode === "--write") writeFileSync(templateFile, next);
  else if (mode === "--check") {
    const current = readFileSync(templateFile, "utf8");
    if (current !== next) { console.error("universal-login.liquid is stale; run node auth0/branding/template.js --write"); process.exitCode = 1; }
  } else process.stdout.write(next);
}
