import * as oidc from "openid-client";
import { AsyncLocalStorage } from "node:async_hooks";
import { readFileSync } from "node:fs";
import qrcode from "qrcode-generator";
import { infrastructureEntry, isRegistrationEntry, launchKey, pasofiHotspotEntry, returnKey } from "./registration-returns.js";
import { randomUUID, timingSafeEqual } from "node:crypto";
import {
  accountAuthenticator, backupCodeCount, backupCodeInput,
  trustedBrowserLifetime, trustedBrowserTokens, trustedBrowserTokensPerCookie,
} from "./authenticator.js";
import { pasoFiStaffAdministration } from "./pasofi-staff-administration.js";
import { staffSessions } from "./staff-sessions.js";
import { createMailer } from "./mail.js";
import { currentBrand, useBrand, withBrandScope } from "./brands.js";
import {
  secret, digest, Rejected, products, accountProducts, internalProducts, registrations,
  productAdministratorRequests, sharedRole, configurableAdminRoles, platformGrant,
} from "./store.js";

const esc = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const compare = (a, b) =>
  typeof a === "string" &&
  typeof b === "string" &&
  timingSafeEqual(Buffer.from(digest(a)), Buffer.from(digest(b)));
const enrollmentCallback = (resource, client, redirectUri) =>
  typeof redirectUri === "string" &&
  resource?.enrollmentCallbacks?.some(callback =>
    callback.redirectUri === redirectUri && (client === undefined || callback.client === client));
const farmerMfaPurpose = "farmer-sensitive-mfa";
const cookie = (name, value, seconds) =>
  "__Host-onesa-" +
  name +
  "=" +
  value +
  "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=" +
  seconds;
// The browser keeps the random tokens (one per account it is trusted for,
// newest first) for 30 days. Each one is checked against its own record.
const trustedBrowserCookie = tokens => cookie("trusted-browser",
  [...new Set(tokens)].slice(0, trustedBrowserTokensPerCookie).join("."),
  tokens.length ? trustedBrowserLifetime / 1000 : 0);
// A plain name for a trusted browser in the account's list. Only this label
// is kept, never the full user agent.
export function browserLabel(agent) {
  const value = String(agent ?? "");
  const browser = /Edg(?:e|A|iOS)?\//.test(value) ? "Edge" : /OPR\/|Opera/.test(value) ? "Opera"
    : /Firefox\/|FxiOS\//.test(value) ? "Firefox" : /SamsungBrowser\//.test(value) ? "Samsung Internet"
    : /Chrome\/|CriOS\//.test(value) ? "Chrome" : /Safari\//.test(value) ? "Safari" : "A browser";
  const system = /iPhone/.test(value) ? "iPhone" : /iPad/.test(value) ? "iPad" : /Android/.test(value) ? "Android"
    : /CrOS/.test(value) ? "ChromeOS" : /Macintosh|Mac OS X/.test(value) ? "Mac" : /Windows/.test(value) ? "Windows"
    : /Linux/.test(value) ? "Linux" : "";
  return system ? browser + " on " + system : browser;
}
const readCookie = (req, key) =>
  (req.headers.get("cookie") ?? "")
    .split(/;\s*/)
    .find((c) => c.startsWith("__Host-onesa-" + key + "="))
    ?.split("=")[1] ?? "";
// The Account site itself uses the device's own typeface, like Company Portal;
// pages reached from a product keep that product's type.
const systemFont = "system-ui, -apple-system, \"Segoe UI\", Roboto, \"Helvetica Neue\", Arial, sans-serif";
const brandVariables = brand => Object.entries({
  font: brand.product ? brand.font : systemFont, bg: brand.bg, surface: brand.surface, ink: brand.ink, heading: brand.heading, muted: brand.muted,
  line: brand.line, field: brand.field, soft: brand.soft, tint: brand.tint, accent: brand.accent,
  "accent-hover": brand.accentHover, "on-accent": brand.onAccent, link: brand.link, focus: brand.focus,
  "header-bg": brand.headerBg, "header-ink": brand.headerInk, "header-line": brand.headerLine, top: brand.top, radius: brand.radius,
  danger: brand.danger, "danger-line": brand.dangerLine, "danger-soft": brand.dangerSoft,
  "word-ink": brand.wordInk ?? brand.headerInk, "mark-bg": brand.markBg ?? brand.accent,
}).map(([name, value]) => "--" + name + ": " + value + ";").join(" ");
const onesaIcon = "https://onesa.eu/brand/icons/v1/onesa-company-180.png";
// The company lockup, onesa with the boxed UG, as an image for the hosted
// Auth0 sign-in page, whose theme takes only an HTTPS logo address. The path
// is versioned: change the file under a new path so caches never mix them.
export const companyLockupPath = "/brand/v1/onesa-ug.svg";
const companyLockup = readFileSync(new URL("./brand/onesa-ug.svg", import.meta.url));
const wifiMark = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 8.5a16 16 0 0 1 20 0M5.5 12.5a11 11 0 0 1 13 0M9 16.5a5.5 5.5 0 0 1 6 0"/><circle cx="12" cy="20" r="1"/></svg>';
// Product icons, drawn as in each product: Farmer's leaf and Factory's factory are
// copied from farmer.onesa.eu and factory.onesa.eu; the Logistics truck is Lucide's
// "truck" (lucide-react 0.453, which Onesa Logistics already ships).
const icon = paths => '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + paths + "</svg>";
const productMarks = {
  wifi: wifiMark,
  // Onesa Mobile's mark (onesa-mobile-frontend/mobile/assets/brand-mark.svg): three bars rising left to right,
  // tilted twelve degrees. It fills its tile, which wears the app icon's deep green.
  bars: '<svg viewBox="0 0 64 64" fill="currentColor" aria-hidden="true"><g transform="translate(20.188 17) skewX(-12)"><rect y="17" width="8" height="13" rx="3"/><rect x="11" y="7" width="8" height="23" rx="3"/><rect x="22" width="8" height="30" rx="3"/></g></svg>',
  leaf: icon('<path d="M20 4C10 3 4 7 4 13a7 7 0 0 0 7 7c6 0 9-6 9-16Z"/><path d="m5 19 10-10M10 14v-4m0 4h4"/>'),
  factory: icon('<path d="M2 20a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V8l-7 5V8l-7 5V4a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2Z"/><path d="M17 18h1"/><path d="M12 18h1"/><path d="M7 18h1"/>'),
  truck: icon('<path d="M14 18V6a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2v11a1 1 0 0 0 1 1h2"/><path d="M15 18H9"/><path d="M19 18h2a1 1 0 0 0 1-1v-3.65a1 1 0 0 0-.22-.624l-3.48-4.35A1 1 0 0 0 17.52 8H14"/><circle cx="17" cy="18" r="2"/><circle cx="7" cy="18" r="2"/>'),
};
// Account's own line icons, drawn on the same 24px grid for its cards and panels.
const accountIcons = {
  products: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>',
  access: '<circle cx="12" cy="12" r="8.5"/><path d="M12 8v8M8 12h8"/>',
  security: '<path d="M12 3.5l7 3v5c0 4.3-2.9 7.6-7 9-4.1-1.4-7-4.7-7-9v-5z"/><path d="M9 12l2 2 4-4"/>',
  password: '<rect x="4.5" y="10.5" width="15" height="10" rx="2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3M12 14.5v2"/>',
  leave: '<path d="M10 4H6.5A2.5 2.5 0 0 0 4 6.5v11A2.5 2.5 0 0 0 6.5 20H10"/><path d="M15 16l4-4-4-4M19 12H9"/>',
};
const tileIcon = name => '<span class="icon-tile" aria-hidden="true">' + icon(accountIcons[name]) + "</span>";
const brandMark = brand => brand.mark === "onesa"
  ? '<img src="' + onesaIcon + '" alt="" width="32" height="32">'
  : '<span class="brand-mark' + (brand.mark === "bars" ? " brand-mark-full" : "") + '" aria-hidden="true">' + (productMarks[brand.mark] ?? esc(brand.name.replace(/^(Onesa|Smart) /, "").charAt(0))) + "</span>";
// The Onesa lockup (owner standard): mark, "onesa", then the product's name small on
// the same baseline; pages with no product and Company Portal pages show "onesa" with a boxed "UG". One
// accessible name for the whole link, so screen readers don't read the parts.
const lockupName = brand => brand.lockup === "ug" ? "Onesa UG"
  : brand.product ? (brand.name.startsWith("Onesa ") ? brand.name : "Onesa " + brand.name) : "Onesa Account";
const lockup = brand => '<a href="/account" class="lockup" aria-label="' + esc(lockupName(brand)) + '">' +
  (brand.lockup === "ug" ? "" : brandMark(brand)) + '<span class="lockup-text" aria-hidden="true">onesa' +
  (brand.lockup === "ug" ? '<span class="lockup-ug">UG</span>' : '<span class="lockup-product">' + esc(brand.word) + "</span>") +
  "</span></a>";
// Signed-in pages carry Sign out in the header, so it is never more than one
// click away, and Administration for the people who run it. The request handler
// records the session's form token and role here, and where an administrator
// goes back to when a change is refused.
const signedInPage = new AsyncLocalStorage();
const headerSignOut = () => {
  const csrf = signedInPage.getStore()?.csrf;
  return csrf ? post("/logout", csrf, '<button class="header-sign-out">Sign out</button>') : "";
};
const headerAdministration = () => {
  const signedIn = signedInPage.getStore();
  return signedIn?.csrf && signedIn.administration ? '<a href="/admin">Administration</a>' : "";
};
const footerSupport = brand => brand.product === "pasofi"
  ? '<a href="tel:+263715092221">PasoFi support</a>' : '<a href="mailto:info@onesa.eu">Support</a>';
const page = (title, body, status = 200, wide = false, resume = null, brand = currentBrand()) =>
  new Response(`<!doctype html><html lang="en"><head>
    <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    ${resume ? '<meta http-equiv="refresh" content="0;url=' + esc(resume) + '">' : ""}
    <title>${esc(title)} · Onesa Account</title>
    <link rel="icon" href="${onesaIcon}">
    <style>
      :root { color-scheme: ${brand.scheme}; ${brandVariables(brand)} }
      * { box-sizing: border-box; }
      body { margin: 0; padding: 24px clamp(16px, 5vw, 64px) 48px; background: var(--bg); color: var(--ink); font: 1rem/1.55 var(--font); }
      header { max-width: 68rem; margin: 0 auto 28px; padding: 8px 0 18px; color: var(--header-ink); display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; border-bottom: 1px solid var(--header-line); }
      header > a { display: flex; align-items: center; gap: 11px; color: var(--header-ink); font-weight: 700; letter-spacing: -.02em; text-decoration: none; }
      header img { width: 36px; height: 36px; }
      main { margin: auto; max-width: 38rem; padding: clamp(22px, 5vw, 36px); background: var(--surface); border: 1px solid var(--line); border-top: 4px solid var(--top); border-radius: 18px; box-shadow: 0 16px 48px rgba(16, 43, 41, .08); overflow-wrap: anywhere; }
      main.wide { max-width: 68rem; }
      h1 { margin: 0 0 16px; color: var(--heading); font-size: clamp(1.75rem, 5vw, 2.25rem); line-height: 1.15; letter-spacing: -.02em; text-wrap: balance; }
      h2 { margin: 1.5rem 0 .5rem; font-size: 1.25rem; }
      p { margin: 0 0 1rem; }
      .muted { color: var(--muted); }
      article { margin: 1rem 0; padding: 1rem; border: 1px solid var(--line); border-radius: 10px; background: var(--soft); }
      .actions, nav { display: flex; flex-wrap: wrap; align-items: center; gap: .75rem 1.25rem; }
      .account-summary, .account-panel { padding: clamp(16px, 3vw, 24px); border: 1px solid var(--line); border-radius: 14px; }
      .account-summary { margin-bottom: 16px; background: var(--tint); }
      .account-summary p, .account-panel p:last-child { margin-bottom: 0; }
      .account-summary .muted { margin-top: .55rem; }
      .account-grid { display: grid; grid-template: "access security" auto "closure security" 1fr / minmax(0, 3fr) minmax(0, 2fr); align-items: start; gap: 16px; }
      .panel-access { grid-area: access; }
      .panel-security { grid-area: security; }
      .panel-closure { grid-area: closure; }
      .account-panel h2 { margin: 0 0 .6rem; color: var(--heading); }
      .icon-tile { display: grid; place-items: center; flex: none; width: 2.5rem; height: 2.5rem; border-radius: 12px; background: var(--tint); color: var(--accent); }
      .icon-tile svg { width: 1.375rem; height: 1.375rem; }
      .feature-cards { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; margin: 1.25rem 0 1.5rem; padding: 0; list-style: none; }
      .feature-cards li { display: grid; align-content: start; gap: .65rem; padding: 14px; border: 1px solid var(--line); border-radius: 14px; color: var(--heading); font-weight: 600; line-height: 1.3; }
      .panel-head { display: flex; align-items: center; gap: .65rem; margin: 0 0 .6rem; }
      .panel-head h2 { margin: 0; }
      .panel-head .icon-tile { width: 2rem; height: 2rem; border-radius: 10px; }
      .panel-head .icon-tile svg { width: 1.125rem; height: 1.125rem; }
      .account-panel form label { margin: 0; }
      .account-panel .actions { align-items: end; gap: .5rem; }
      .account-panel details summary { padding: .45rem 0; cursor: pointer; color: var(--muted); }
      .account-panel details[open] summary { margin-bottom: .35rem; }
      .status-pill { display: inline-block; border-radius: 999px; padding: .18rem .62rem; background: #E8EDF3; color: #31445D; font-size: .875rem; font-weight: 700; }
      .status-active { background: #DDF1E7; color: #165440; }
      .status-pending { background: #FFF0D3; color: #6B430C; }
      .products { display: grid; gap: .55rem; padding: 0; margin: .75rem 0 1rem; list-style: none; }
      .products li { display: grid; gap: .35rem; padding: .75rem; border: 1px solid var(--line); border-radius: 10px; }
      .products li:target { border-color: var(--accent); background: var(--tint); }
      .product-states { display: flex; flex-wrap: wrap; align-items: center; gap: .35rem; }
      .intranet-areas { display: grid; gap: .5rem; }
      .intranet-area { display: grid; gap: .35rem; padding: .55rem 0 0; border-top: 1px solid var(--line); }
      .authenticator-setup { margin-bottom: 1.5rem; }
      .authenticator-qr { display: block; max-width: min(100%, 260px); height: auto; margin: 0 0 .5rem; image-rendering: pixelated; }
      .authenticator-manual summary { width: fit-content; min-height: 44px; padding: .6rem 0; cursor: pointer; color: var(--link); }
      .authenticator-manual p { margin-bottom: .5rem; }
      .authenticator-verification form { display: grid; gap: .75rem; max-width: 20rem; }
      .authenticator-verification label { margin: 0; gap: .375rem; font-weight: 600; }
      .authenticator-verification input { width: 100%; font-variant-numeric: tabular-nums; }
      .authenticator-verification button, .authenticator-verification input { min-height: 48px; }
      .authenticator-verification input { font-size: 1.375rem; letter-spacing: .3em; text-align: center; }
      .authenticator-verification button { width: 100%; justify-content: center; font-weight: 700; }
      .identity-admin { display: grid; gap: 1.5rem; }
      .identity-admin h2 { margin: 0 0 .65rem; color: var(--heading); }
      .identity-admin h3 { margin: 0 0 .5rem; color: var(--heading); font-size: 1rem; }
      .identity-admin label { min-width: 0; margin: 0; gap: .35rem; font-weight: 600; }
      .identity-admin :is(input, select) { width: 100%; }
      .identity-admin button { font-weight: 600; }
      .admin-toolbar { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); align-items: start; gap: 1rem; }
      .admin-form form, .admin-search { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: end; gap: .65rem; }
      .admin-panel, .admin-account { border: 1px solid var(--line); border-radius: 12px; background: var(--soft); }
      .identity-admin summary { cursor: pointer; }
      .admin-panel > summary { padding: .8rem 1rem; font-weight: 700; color: var(--heading); }
      .admin-panel-body { padding: 0 1rem 1rem; }
      .admin-panel-body p:last-child { margin-bottom: 0; }
      .admin-list { display: grid; gap: .6rem; margin: 0; padding: 0; list-style: none; }
      .admin-account > summary { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; align-items: center; gap: .55rem 1rem; padding: .85rem 1rem; }
      .admin-account > summary::-webkit-details-marker { display: none; }
      .admin-account > summary::after { content: ""; width: .5rem; height: .5rem; border: solid var(--muted); border-width: 0 2px 2px 0; transform: rotate(45deg); }
      .admin-account[open] > summary::after { transform: rotate(225deg); }
      .admin-account-meta { display: flex; flex-wrap: wrap; gap: .4rem; justify-content: end; }
      .admin-account-body { padding: 1rem; border-top: 1px solid var(--line); background: var(--surface); border-radius: 0 0 12px 12px; }
      .admin-account-body > * + * { margin-top: 1rem; }
      .admin-account-body > p { margin-bottom: 0; }
      .admin-detail { display: grid; gap: .6rem; }
      .admin-detail > * { margin: 0; }
      .admin-row { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .6rem 1rem; padding: .75rem; border: 1px solid var(--line); border-radius: 8px; }
      .admin-row p { margin: 0; }
      .admin-identity { display: grid; justify-items: start; gap: .2rem; min-width: 0; }
      .admin-step { display: grid; grid-template-columns: minmax(0, 1fr) 5rem minmax(0, 27rem); }
      .admin-step > .status-pill { justify-self: start; }
      .admin-step-actions { display: flex; flex-wrap: wrap; align-items: center; justify-content: end; gap: .5rem; min-width: 0; }
      .admin-step-actions > details[open] { flex: 1 1 100%; }
      .admin-actions { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; }
      .admin-actions button[value="active"] { background: var(--accent); border-color: var(--accent); color: var(--on-accent); }
      .admin-actions button[value="active"]:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
      .admin-actions button[value="deleted"] { color: var(--danger); border-color: var(--danger-line); }
      .admin-actions button[value="deleted"]:hover { background: var(--danger-soft); }
      .admin-access form { grid-template-columns: minmax(0, 2fr) minmax(0, 1fr) auto; }
      .admin-audit { max-height: 30rem; overflow: auto; }
      .admin-audit details { border-bottom: 1px solid var(--line); }
      .admin-audit summary { padding: .6rem 0; }
      .admin-audit time { color: var(--muted); font-size: .875rem; }
      .admin-audit p { margin: .25rem 0; }
      .admin-audit pre { margin: .5rem 0; white-space: pre-wrap; }
      @media (max-width: 700px) { .admin-toolbar { grid-template-columns: 1fr; } }
      @media (max-width: 460px) {
        .admin-form form, .admin-search { grid-template-columns: 1fr; }
        .admin-account > summary { grid-template-columns: minmax(0, 1fr) auto; }
        .admin-account > summary::after { grid-column: 2; grid-row: 1; }
        .admin-account-meta { grid-column: 1 / -1; justify-content: start; }
        .admin-step { grid-template-columns: minmax(0, 1fr) auto; }
        .admin-step-actions { grid-column: 1 / -1; justify-content: start; }
        header nav { gap: .35rem .85rem; font-size: .9375rem; }
        header nav .header-sign-out { padding: .3rem .65rem; }
      }
      @media (max-width: 700px) { .account-grid { grid-template: "access" "security" "closure" / minmax(0, 1fr); } }
      label { display: inline-grid; max-width: 100%; margin: .3rem; gap: .2rem; }
      a { color: var(--link); text-underline-offset: 3px; }
      a:hover { color: var(--accent-hover); }
      header nav a { display: inline-flex; align-items: center; min-height: 36px; }
      header nav form { margin: 0; }
      header nav .header-sign-out { min-height: 36px; padding: .3rem .8rem; border-color: color-mix(in srgb, currentColor 40%, transparent); border-radius: 999px; background: transparent; color: var(--header-ink); font-weight: 600; cursor: pointer; }
      header nav .header-sign-out:hover { background: rgba(127, 127, 127, .12); }
      input, select, button, .primary { max-width: 100%; min-height: 44px; padding: .55rem .75rem; font: inherit; border: 1px solid var(--field); border-radius: 10px; background: var(--surface); color: var(--ink); }
      button, .primary { border-radius: var(--radius); }
      button, .primary { cursor: pointer; }
      button:not(.primary) { border-color: var(--accent); color: var(--link); font-weight: 600; }
      button:not(.primary):hover { background: var(--tint); }
      /* Administration keeps neutral secondary buttons, so removing or declining never looks like approving. */
      :where(.identity-admin) button:not(.primary) { border-color: var(--field); color: var(--ink); }
      :where(.identity-admin) button:not(.primary):hover { background: var(--soft); }
      .primary { display: inline-flex; align-items: center; justify-content: center; background: var(--accent); border-color: var(--accent); color: var(--on-accent); text-decoration: none; }
      .primary:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
      :is(a, button, input, select, summary):focus-visible { outline: 3px solid var(--focus); outline-offset: 3px; }
      .next { margin: 1.25rem 0 1rem; }
      .actions + p { margin-top: 1.25rem; }
      .notice, .alert { padding: .75rem 1rem; border-radius: 10px; border: 1px solid var(--line); background: var(--tint); }
      .alert { border-color: #CBA6AB; background: #FFF3F4; color: #6E1F28; }
      .hint { margin: .5rem 0 0; font-size: .9375rem; }
      .status-list { display: grid; gap: .5rem; margin: 0 0 1rem; padding: 0; list-style: none; }
      .status-list li { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem; }
      .status-none { background: #EEF1F4; color: #3E4C5C; }
      .security-item + .security-item { margin-top: 1rem; padding-top: 1rem; border-top: 1px solid var(--line); }
      .security-item h3 { margin: 0 0 .4rem; font-size: 1rem; color: var(--heading); }
      .security-item p { margin-bottom: .5rem; }
      .authenticator-verification label.trust-browser { display: flex; align-items: flex-start; gap: .6rem; font-weight: 600; line-height: 1.35; }
      .authenticator-verification .trust-browser input { flex: none; width: 1.3rem; height: 1.3rem; min-height: 0; margin: .05rem 0 0; padding: 0; accent-color: var(--accent); }
      .authenticator-verification .trust-browser-hint { margin: -.4rem 0 0 1.9rem; font-size: .9rem; }
      .trusted-browsers { margin: .25rem 0 .75rem; padding: 0; list-style: none; }
      .trusted-browsers li { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .35rem .75rem; padding: .6rem 0; border-top: 1px solid var(--line); }
      .trusted-browsers li:first-child { border-top: 0; padding-top: 0; }
      .trusted-browsers form { margin: 0; }
      .trusted-browsers button { min-height: 36px; padding: .3rem .7rem; }
      .text-action, .open-product, .actions > a:not(.primary), .help > summary { display: inline-flex; align-items: center; min-height: 44px; }
      .authenticator-setup { display: grid; gap: 1rem; margin: 0 0 1.5rem; padding-left: 1.25rem; }
      .authenticator-setup li { padding-left: .25rem; }
      .authenticator-setup li > strong { display: block; color: var(--heading); }
      .setup-options { display: flex; flex-direction: column; gap: .75rem; margin-top: .6rem; }
      .setup-phone, .setup-scan { display: grid; gap: .4rem; justify-items: start; }
      .setup-key { display: inline-block; padding: .4rem .6rem; border-radius: 8px; background: var(--soft); border: 1px solid var(--line); font-size: 1.0625rem; letter-spacing: .06em; word-spacing: .25em; user-select: all; }
      @media (hover: hover) and (pointer: fine) { .setup-options { flex-direction: column-reverse; } }
      .help { margin-top: 1.25rem; }
      .help + .help { margin-top: 0; }
      .help > summary { cursor: pointer; color: var(--link); font-size: .875rem; }
      .backup-codes { columns: 2 8.5rem; column-gap: 1.5rem; padding-left: 2.25rem; font-size: 1.05rem; line-height: 1.9; white-space: nowrap; }
      footer { max-width: 68rem; margin: 28px auto 0; font-size: .875rem; }
      footer nav { justify-content: center; gap: 0 1.25rem; }
      footer a { display: inline-flex; align-items: center; min-height: 44px; color: var(--muted); }
      footer a:hover { color: var(--ink); }
      .fallback { visibility: hidden; animation: reveal-fallback 0s 10s forwards; }
      @keyframes reveal-fallback { to { visibility: visible; } }
    
      .brand-band { margin: -24px calc(-1 * clamp(16px, 5vw, 64px)) 28px; padding: 14px clamp(16px, 5vw, 64px); background: var(--header-bg); border-bottom: 1px solid var(--header-line); }
      .brand-band header { margin-bottom: 0; padding: 0; border: 0; }
      .brand-band nav a { color: var(--header-ink); opacity: .9; }
      .brand-mark { display: grid; place-items: center; width: 36px; height: 36px; border-radius: 10px; background: var(--mark-bg); color: var(--on-accent); font-weight: 800; }
      .brand-mark svg { width: 22px; height: 22px; }
      header > a.lockup { gap: .3em; min-width: 0; font-size: clamp(1.375rem, 7vw, 1.625rem); font-weight: 800; line-height: 1; letter-spacing: -.03em; white-space: nowrap; }
      .lockup img { width: 1.1em; height: 1.1em; flex: none; }
      .lockup .brand-mark { flex: none; width: 1.75em; height: 1.75em; border-radius: .45em; font-size: .63em; letter-spacing: 0; }
      .lockup .brand-mark svg { width: 1.25em; height: 1.25em; }
      .lockup .brand-mark-full svg { width: 100%; height: 100%; }
      .lockup-text { min-width: 0; }
      .lockup-product { margin-left: .65em; font-size: min(.43em, 3.6vw); font-weight: 400; letter-spacing: .01em; color: var(--word-ink); }
      /* The boxed UG of the main Onesa logo, as the Company Portal draws it (onesa-portal-base.css): a box 2.22 by 1.8
         of the UG letters, which are .14 of "onesa" but never under 6px, and its bottom edge on the baseline
         (overflow:hidden puts an inline-block's baseline at its bottom). */
      .lockup-ug { display: inline-block; box-sizing: border-box; width: 2.22em; height: 1.8em; overflow: hidden; margin-left: .3em; border: max(1px, .13em) solid currentColor; font-size: max(.14em, .375rem); font-weight: 800; letter-spacing: .02em; line-height: calc(1.8em - 2 * max(1px, .13em)); text-align: center; vertical-align: baseline; }
      .brand-via { margin: 1.5rem 0 0; font-size: .8125rem; color: var(--muted); }
</style></head><body>
    ${brand.product ? '<div class="brand-band">' : ""}<header>${lockup(brand)}
    <nav aria-label="Account"><a href="/account">My account</a>${headerAdministration()}${headerSignOut()}</nav></header>${brand.product ? "</div>" : ""}
    <main${wide ? ' class="wide"' : ""}><h1>${esc(title)}</h1>${body}${brand.product ? '<p class="brand-via">Secured by your Onesa account.</p>' : ""}</main>
    <footer><nav aria-label="Onesa UG"><a href="https://onesa.eu/en/impressum">Legal notice</a><a href="https://onesa.eu/en/privacy">Privacy</a>${footerSupport(brand)}</nav></footer></body></html>`,
    { status, headers: { "content-type": "text/html; charset=utf-8" } },
  );
// Customers have no "Onesa administrator" to ask. Point them to the support
// that runs their product: PasoFi has its own line, everyone else writes to Onesa.
const supportLine = (brand = currentBrand()) => brand.product === "pasofi"
  ? "PasoFi support: WhatsApp or call +263 715 092 221."
  : 'Onesa support: <a href="mailto:info@onesa.eu">info@onesa.eu</a>.';
const deletionPath = "/account/delete";
const backupCodesPath = "/account/backup-codes";
const replaceAuthenticatorPath = "/account/authenticator/replace";
const trustedBrowsersPath = "/account/trusted-browsers/remove";
// PasoFi staff roles that may trust a browser after an ordinary sign-in.
const pasofiTrustRoles = new Set(["administrator", "agent", "support"]);
const signOutEverywherePath = "/account/sign-out-everywhere";
// An email address may wrap before its @ when the line is too short for it.
const emailText = email => "<!--email_off-->" +
  (email.length > 28 ? esc(email).replace("@", "<wbr>@") : esc(email)) + "<!--/email_off-->";
const signedInAs = email => '<p class="muted">Signed in as <strong>' + emailText(email) + "</strong></p>";
const backLink = (href, label) => '<p><a class="text-action" href="' + esc(href) + '">' + esc(label) + "</a></p>";
const nextStep = (href, label) => '<p class="next"><a class="primary" href="' + esc(href) + '">' + esc(label) + "</a></p>";
const stepExpired = (status = 400, pasoFiStaff = false) => page("Sign-in took too long", pasoFiStaff
  ? "<p>This verification has expired. Return to PasoFi Staff and sign in again for a new code check.</p>" +
    nextStep("https://pasofi.mobile.onesa.eu/admin", "Back to PasoFi Staff")
  : "<p>For your security, this step only lasts a few minutes. Go back to the app or website you were signing in to and start again.</p>" +
    backLink("/account", "Open your Onesa account"), status);
// A page rather than a redirect to sign-in: browsers apply this site's
// form-action policy to every redirect that follows a form, so a redirect from
// here to the sign-in provider would be blocked and the button would do nothing.
const sessionEnded = back => page("Sign in to continue", "<p>For your security, you were signed out. Sign in again to carry on; nothing was changed.</p>" +
  nextStep("/login?return=" + encodeURIComponent(back), "Sign in again"), 401);
const invitationIncomplete = () => page("This invitation link is incomplete",
  "<p>Part of the link is missing. Open it again from the message you received, or copy the whole link into your browser.</p>" +
  '<p class="muted">Still not working? Ask the person who invited you for a new link. ' + supportLine() + "</p>", 400);
const methodNotAllowed = allow => {
  const response = page("This page can’t do that", "<p>Go back and try again from your account.</p>" + nextStep("/account", "Open your account"), 405);
  response.headers.set("allow", allow);
  return response;
};
// The store's reason for refusing a change, as a sentence, with a way back.
const refusedPage = reason => {
  const back = signedInPage.getStore()?.back;
  return page("That didn’t go through", "<p>" + esc(/[.!?]$/.test(reason) ? reason : reason + ".") + "</p>" +
    (back ? nextStep(back, "Back to administration")
      : nextStep("/account", "Open your account") + '<p class="muted">If you need help, contact us. ' + supportLine() + "</p>"), 409);
};
// Signing in failed for a reason the person can act on. Signing out at the
// provider first lets them choose another sign-in method or address.
const signInRefused = (reason, csrf) => {
  const other = label => post("/logout", csrf, '<button class="primary">' + label + "</button>");
  const help = '<p class="muted next">If you need help, contact us. ' + supportLine() + "</p>";
  if (reason === "Existing account needs ownership verification")
    return page("This email already has an account", "<p>You signed in a different way than before. Sign in again the way you first did, for example with your password.</p>" +
      other("Sign in another way") + help, 409);
  if (reason === "Invitation expired or unavailable")
    return page("This invitation can’t be used", "<p>An invitation link works once, for 24 hours, and only with the email address it was sent to. " +
      "Sign in with that address, or ask the person who invited you for a new link.</p>" + other("Use another email address") + help, 409);
  return page("We couldn’t finish signing you in", "<p>" + esc(reason) + ".</p>" + other("Sign in another way") + help, 409);
};
const accountUnusable = csrf => page("Account can’t be used",
  "<p>This Onesa account is suspended, being deleted, or was not approved.</p>" +
  post("/logout", csrf, "<button>Use a different account</button>") +
  '<p class="muted next">If you think this is a mistake, contact us. ' + supportLine() + "</p>", 403);
const signInFailed = (heading, text, retry, status, reference) => page(heading, "<p>" + text + "</p>" + nextStep(retry, "Sign in again") +
  '<p class="muted">If it happens again, contact us' + (reference ? " and mention reference <strong>" + esc(reference) + "</strong>" : "") + ". " + supportLine() + "</p>", status);
const failureReference = () => randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase();
const logSignInFailure = (reference, stage, errorClass = "Error") => {
  const safeClass = typeof errorClass === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(errorClass) ? errorClass : "Error";
  console.error(JSON.stringify({ event: "identity_sign_in_failed", reference, stage, errorClass: safeClass }));
};
const verificationPage = (destination, env, outcome) => {
  const resend = outcome === "required" || outcome === "unavailable";
  const continueLink = '<a' + (env.verification && resend ? "" : ' class="primary"') + ' href="' +
    esc(verificationRetryPath(destination, env.origin)) + '">I have confirmed my email</a>';
  const resendLink = '<a class="primary" href="' + esc(verificationRetryPath(destination, env.origin, "resend")) + '">Send the email again</a>';
  const copy = {
    required: ["Confirm your email", "We sent a confirmation link to your email address. Open it, then come back here and continue.", 403],
    accepted: ["Check your inbox", "We sent a new confirmation email. Open the link in it, then come back here and continue.", 403],
    limited: ["Email already sent", "Check your inbox and spam folder for the confirmation email. You can ask for another one in ten minutes.", 429],
    unavailable: ["Email not sent", "We couldn’t send the confirmation email just now. Try again in a few minutes.", 503],
  };
  const [heading, text, status] = copy[outcome];
  const help = env.verification
    ? '<div class="actions">' + (resend ? resendLink : "") + continueLink + '</div>'
    : '<div class="actions">' + continueLink + '</div><p class="muted">No email after a few minutes? Check your spam folder. ' + supportLine() + "</p>";
  return page(heading, '<p>' + text + '</p>' + help, status);
};
const verificationOutcomes = new Map([
  ["Onesa email verification is required.", "required"],
  ["Onesa email verification request accepted.", "accepted"],
  ["Onesa email verification request is rate limited.", "limited"],
  ["Onesa email verification request unavailable.", "unavailable"],
]);
const signInFailure = (code, description, destination, env) => {
  const outcome = code === "access_denied" && verificationOutcomes.get(description);
  if (outcome) return verificationPage(destination, env, outcome);
  const origin = env.origin;
  const retry = nextStep(retryPath(destination, origin), "Sign in again");
  const messages = {
    access_denied: ["Access not approved", "Your Onesa account can’t be used for this yet. It may still be waiting for approval, or its access was changed.", 403],
    login_required: ["Sign-in timed out", "Your sign-in took too long to finish. Start again; it only takes a moment.", 401],
    interaction_required: ["One more step needed", "Sign-in needs you to finish a step, such as confirming your email or entering a code. Start again and complete each step.", 401],
    consent_required: ["Sign in again", "Please sign in again to continue.", 401],
    temporarily_unavailable: ["Sign-in is temporarily unavailable", "Onesa sign-in is busy or being updated. Wait a minute, then try again.", 503],
    server_error: ["Sign-in didn’t work", "Something went wrong on our side. Wait a minute, then try again.", 502],
    invalid_request: ["Sign-in link expired", "This sign-in link is incomplete or has expired. Start again.", 400],
    invalid_grant: ["Sign-in link already used", "This sign-in link has expired or was already used. Start a fresh sign-in.", 400],
    mfa_required: ["Enter your authenticator code", "Sign-in needs a code from your authenticator app. Start again and enter the code when asked.", 403],
    mfa_enrollment_needed: ["Set up your authenticator first", "Add an authenticator app to your Onesa account, then sign in again.", 403],
    account_disabled: ["Account disabled", "This account can’t be used right now.", 403],
  };
  const known = Object.hasOwn(messages, code) ? messages[code] : null;
  if (known) {
    let [heading, text] = known;
    if (code === "access_denied" && /could not verify a fresh second factor/i.test(description || ""))
      [heading, text] = ["Enter your authenticator code", "Sign-in needs a fresh code from your authenticator app. Sign in again and enter the code when asked."];
    else if (code === "access_denied" && /access is temporarily unavailable|access is unavailable for this application/i.test(description || ""))
      [heading, text] = ["Sign-in is temporarily unavailable", "Onesa couldn’t check your access just now. Wait a minute, then try again."];
    const help = ["access_denied", "account_disabled", "server_error"].includes(code)
      ? '<p class="muted">If this keeps happening or seems wrong, contact us. ' + supportLine() + "</p>" : "";
    return page(heading, "<p>" + esc(text) + "</p>" + retry + help, known[2]);
  }
  const reference = failureReference();
  logSignInFailure(reference, "provider_callback", "UnrecognizedOAuthError");
  return signInFailed("Sign-in didn’t work", "Something unexpected happened during sign-in. Try again.", retryPath(destination, origin), 502, reference);
};
const redirect = (url, cookies = []) => {
  const headers = new Headers({ location: url });
  for (const c of cookies) headers.append("set-cookie", c);
  return new Response(null, { status: 303, headers });
};
const accountSections = new Set(["#product-access", "#account-security", "#account-closure"]);
const accessPath = (product, role) => "/access?" + new URLSearchParams({ product, role });
const retryPath = (destination, origin) => {
  const target = new URL(destination, origin);
  const factorRoute = target.searchParams.get("_factor");
  target.searchParams.delete("_factor");
  target.searchParams.delete("_factor_primary");
  if (factorRoute === "/step-up" || factorRoute === "/verify-factor")
    return factorRoute + "?return=" + encodeURIComponent(target.pathname + target.search + target.hash);
  if (target.pathname === deletionPath)
    return (target.searchParams.has("_reauth") ? "/confirm-sign-in" : "/login") + "?return=" + encodeURIComponent(deletionPath);
  if (target.pathname === backupCodesPath) return "/verify-factor?return=" + encodeURIComponent(backupCodesPath);
  const invite = target.searchParams.get("invite");
  const tier = target.searchParams.get("enrollment");
  if (tier === "admin" || tier === "user") {
    const query = new URLSearchParams({ audience: tier });
    for (const key of ["invite", "product", "platform", "entry"])
      if (target.searchParams.has(key)) query.set(key, target.searchParams.get(key));
    return "/login?" + query;
  }
  if (invite && /^[A-Za-z0-9_-]{43}$/.test(invite)) {
    const query = new URLSearchParams({ invite });
    if (target.pathname === "/access" && target.searchParams.get("product") === "pasofi" &&
        target.searchParams.get("role") === "agent") query.set("return", accessPath("pasofi", "agent"));
    return "/login?" + query;
  }
  if (target.pathname === "/account" && target.searchParams.get("_signup") === "1")
    return "/login?return=%2Faccount%3F_signup%3D1";
  if (target.pathname === "/account" && accountSections.has(target.hash))
    return "/login?return=" + encodeURIComponent("/account" + target.hash);
  return ["/admin", "/access"].includes(target.pathname)
    ? "/login?return=" + encodeURIComponent(
        target.pathname + target.search,
      )
    : "/login";
};
const verificationRetryPath = (destination, origin, action = "continue") => {
  const retry = new URL(retryPath(destination, origin), origin);
  retry.searchParams.set("email_verification", action);
  return retry.pathname + retry.search;
};
const hidden = (key, value) =>
  '<input type="hidden" name="' + key + '" value="' + esc(value) + '">';
const post = (path, csrf, body) =>
  '<form method="post" action="' +
  path +
  '">' +
  hidden("csrf", csrf) +
  body +
  "</form>";
const options = (items, selected) =>
  items.map((item) =>
    '<option value="' + esc(item) + '"' + (item === selected ? " selected" : "") + ">" + esc(adminLabel(item)) + "</option>"
  ).join("");
const accessLabels = { pending: "Awaiting approval", active: "Approved", revoked: "Access removed", rejected: "Request declined" };
const staffLabels = {
  pending: "Staff request pending",
  active: "Staff approved",
  rejected: "Staff request declined",
  revoked: "Staff access removed",
};
const administratorLabels = {
  pending: "Administrator request pending",
  active: "Administrator approved",
  rejected: "Administrator request declined",
  revoked: "Administrator access removed",
};
const pill = (status, label) => '<span class="status-pill status-' + esc(status) + '">' + esc(label) + "</span>";
const intranet = new Map([["portal", "Portal"], ["internal-documents", "Internal documents"]]);
const intranetName = "Onesa Intranet";
const adminLabel = value => value === "hr" ? "HR" : value.charAt(0).toUpperCase() + value.slice(1).replaceAll("-", " ");
const deleteRequestButton = '<button name="status" value="deleted">Delete request</button>';
const adminProductName = product => {
  if (intranet.has(product)) return intranetName + " · " + intranet.get(product);
  if (product === "identity") return "Onesa Identity";
  if (product === "engineering-documents") return "Engineering Documents";
  return accountProducts.get(product)?.name || adminLabel(product);
};
const auditDate = new Intl.DateTimeFormat("en-GB", {
  dateStyle: "medium", timeStyle: "short", timeZone: "UTC",
});
const presentedProducts = (entries) => new Map(Array.from(entries, ([product, entry]) =>
  intranet.has(product) ? ["intranet", { name: intranetName }] : [product, entry]));
const productSelect = (label, entries) =>
  '<label>' + esc(label) + '<select name="product" required><option value="" disabled selected>Choose a product</option>' +
  Array.from(presentedProducts(entries), ([product, { name }]) => '<option value="' + esc(product) + '">' + esc(name) + "</option>").join("") +
  "</select></label>";
const mfaClaim = "https://onesa.eu/claims/mfa_time";
const freshFactor = (factor, now) => Number.isSafeInteger(factor) &&
  factor > 0 && factor <= now && now - factor <= 300000;
function factorVerification(title, destination, message, status = 403) {
  return page(title, "<p>" + esc(message) + "</p>" + nextStep(destination, "Verify with your authenticator"), status);
}
function authenticatorSetup(email, key) {
  if (!key) return "";
  const account = encodeURIComponent(email.replaceAll(":", " "));
  const link = "otpauth://totp/Onesa:" + account + "?secret=" + key + "&issuer=Onesa";
  const qr = qrcode(0, "M");
  qr.addData(link);
  qr.make();
  // People often set this up on the phone that holds the authenticator app,
  // where a QR code can't be scanned: offer the app link and a readable key.
  return '<ol class="authenticator-setup">' +
    '<li><strong>Get an authenticator app</strong> For example Google Authenticator, Microsoft Authenticator or 1Password. Skip this step if you have one.</li>' +
    '<li><strong>Add your Onesa account to the app</strong>' +
    '<span class="setup-options"><span class="setup-phone">On this phone: <a class="primary" href="' + esc(link) + '">Add to authenticator app</a></span>' +
    '<span class="setup-scan">On another device: scan this code.' +
    '<img class="authenticator-qr" src="' + qr.createDataURL(5) + '" alt="QR code for adding Onesa to an authenticator app"></span></span>' +
    '<details class="authenticator-manual"><summary>Type a setup key instead</summary>' +
    '<p>In the app, choose to enter a key, name the account Onesa, and type:</p>' +
    '<p><code class="setup-key" aria-label="Authenticator setup key">' + esc(key.match(/.{1,4}/g).join(" ")) + '</code></p></details></li>' +
    '<li><strong>Enter the 6-digit code</strong> The app now shows a code for Onesa. Type it below.</li></ol>';
}
// A person whose phone is lost has no other way in; say who can help.
const lostAuthenticator = (brand = currentBrand()) =>
  '<details class="help"><summary>Lost your phone or authenticator app?</summary><p>' +
  "If you saved backup codes, use one of them instead. Otherwise: " +
  (brand.product === "pasofi"
    ? "Contact PasoFi support (WhatsApp or call +263 715 092 221)."
    : 'Write to <a href="mailto:info@onesa.eu">info@onesa.eu</a> from your account’s email address.') +
  " Once we’ve confirmed it’s you, your authenticator is reset and you add a new one at your next sign-in.</p></details>";
// Shown under the 6-digit code once an authenticator is set up.
const backupEntry = (path, csrf, label) =>
  '<details class="help backup-entry"><summary>Use a backup code instead</summary>' +
  post(path, csrf, '<label>Backup code<input name="code" required maxlength="13" autocomplete="off" ' +
    'autocapitalize="characters" spellcheck="false" pattern="[A-Za-z0-9 \\-]{10,13}"></label>' +
    "<button>" + esc(label) + "</button>") + "</details>";
const codeFeedback = code => '<p class="alert" role="alert">' + (backupCodeInput(code)
  ? "That backup code didn’t work. Check it, or use another: each backup code works only once."
  : "That code didn’t work. Codes change every 30 seconds: enter the one your app shows now.") + "</p>";
async function sendVerificationEmail(verification, subject, accountClient) {
  const options = {
    method: "POST",
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  };
  const response = await fetch(verification.origin + "/oauth/token", {
    ...options,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      grant_type: "client_credentials",
      audience: verification.origin + "/api/v2/",
      scope: "update:users",
      client_id: verification.clientId,
      client_secret: verification.clientSecret,
    }),
  });
  if (!response.ok) return false;
  const { access_token, token_type } = await response.json();
  if (typeof access_token !== "string" || !/^[A-Za-z0-9._~-]{16,16384}$/.test(access_token) ||
      typeof token_type !== "string" || token_type.toLowerCase() !== "bearer")
    return false;
  const job = await fetch(verification.origin + "/api/v2/jobs/verification-email", {
    ...options,
    headers: { authorization: "Bearer " + access_token, "content-type": "application/json" },
    body: JSON.stringify({ user_id: subject, client_id: accountClient }),
  });
  return job.ok;
}
// Removes the person's Auth0 user once their deletion request is being
// processed. It needs the delete:users scope on the verification client.
async function deleteAuth0User(verification, subject) {
  const options = { redirect: "error", signal: AbortSignal.timeout(5000) };
  const response = await fetch(verification.origin + "/oauth/token", {
    ...options,
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      grant_type: "client_credentials",
      audience: verification.origin + "/api/v2/",
      scope: "delete:users",
      client_id: verification.clientId,
      client_secret: verification.clientSecret,
    }),
  });
  if (!response.ok) return false;
  const { access_token, token_type, scope } = await response.json();
  if (typeof access_token !== "string" || !/^[A-Za-z0-9._~-]{16,16384}$/.test(access_token) ||
      typeof token_type !== "string" || token_type.toLowerCase() !== "bearer" ||
      (typeof scope === "string" && !scope.split(" ").includes("delete:users")))
    return false;
  const removed = await fetch(verification.origin + "/api/v2/users/" + encodeURIComponent(subject), {
    ...options,
    method: "DELETE",
    headers: { authorization: "Bearer " + access_token },
  });
  // 404: already gone, which is the outcome we want.
  return removed.status === 204 || removed.status === 404;
}
const longDate = new Intl.DateTimeFormat("en-GB", { dateStyle: "long", timeZone: "UTC" });
const deletionWindow = 30 * 86400000;
const deletionStepName = target => target === "auth0" ? "Onesa sign-in (Auth0)" : adminProductName(target);
const deletionContact = (brand = currentBrand()) =>
  'Email <a href="mailto:info@onesa.eu">info@onesa.eu</a> from your account’s email address' +
  (brand.product === "pasofi" ? ", or contact PasoFi support (WhatsApp or call +263 715 092 221)" : "");
// What stays after a deletion, and for how long. The GDPR sets no fixed
// periods: it allows keeping only what a law requires (Art. 17(3)(b)) or what
// is needed for legal claims (Art. 17(3)(e)), and only as long as needed
// (Art. 5(1)(e)). The periods are those of German law, which Onesa UG
// follows. Pruning is applyRetention in store.js.
const retainedRecords = () =>
  "<li>Records a law requires us to keep, and only those. Under German commercial and tax law, for example, " +
  "books and annual accounts stay for 10 years, invoices and receipts for 8 years, and business letters for 6 years (§ 257 HGB, § 147 AO). " +
  "We use them for nothing else.</li>" +
  "<li>A record that you asked us to delete your account: the reference and dates, without your email address. " +
  "It shows we did what you asked, and goes 12 months after we finish.</li>" +
  "<li>Security records of changes to your account, such as access requests, approvals and authenticator changes. They name you by an internal number; " +
  "a record of an invitation or an email change also holds the address involved. They go 12 months after each change.</li>";
function deletionEmail(origin, kind, email, reference, requestedAt) {
  const keep = origin + "/delete-account#what-we-keep";
  const lines = kind === "requested" ? [
    "We received your request on " + longDate.format(requestedAt) + " to delete your Onesa account (" + email + ").",
    "Reference: " + reference,
    "You’re signed out and can no longer use Onesa apps with this account. We finish deleting your data by " +
      longDate.format(requestedAt + deletionWindow) + " and will email you when it’s done.",
    "Some records stay for a limited time because the law requires it: " + keep,
    "Didn’t ask for this? Reply to this email or write to info@onesa.eu straight away, and quote your reference.",
  ] : [
    "We’ve finished deleting your Onesa account (" + email + ").",
    "Reference: " + reference,
    "Your sign-in, email address and access to Onesa apps are gone, and each app has deleted your data.",
    "Some records stay for a limited time because the law requires it: " + keep,
    "This is the last email we’ll send to this address about your account. Questions? Reply, or write to info@onesa.eu.",
  ];
  return {
    subject: (kind === "requested" ? "We’re deleting your Onesa account" : "Your Onesa account is deleted") + " (" + reference + ")",
    text: lines.join("\n\n") + "\n\nOnesa UG\n",
    html: '<div style="font:16px/1.5 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;color:#10302a;max-width:560px">' +
      // The company lockup, onesa with the main logo's boxed UG, as text: emails carry no images.
      '<p style="margin:0 0 24px;font-size:26px;font-weight:800;line-height:1.1;letter-spacing:-0.03em;color:#102B29;white-space:nowrap">' +
      'onesa<span style="display:inline-block;box-sizing:border-box;width:14px;height:11px;overflow:hidden;margin-left:2px;border:1px solid #102B29;font-size:6px;font-weight:800;letter-spacing:0.02em;line-height:9px;text-align:center;vertical-align:baseline">UG</span></p>' +
      lines.map(line => "<p>" + esc(line).replace(esc(keep), '<a href="' + esc(keep) + '">' + esc(keep) + "</a>") + "</p>").join("") +
      '<p style="color:#5b6f69">Onesa UG</p></div>',
  };
}
export function authClient(env, transport) {
  let configured;
  async function get() {
    if (!configured) {
      const result = await oidc.discovery(
        new URL(env.issuer),
        env.clientId,
        {
          client_secret: env.clientSecret,
          id_token_signed_response_alg: "RS256",
        },
        undefined,
        transport ? { [oidc.customFetch]: transport } : undefined,
      );
      oidc.enableNonRepudiationChecks(result);
      configured = result;
    }
    return configured;
  }
  return {
    async authorize(args) {
      return oidc.buildAuthorizationUrl(await get(), args).href;
    },
    async redeem(url, challenge) {
      const tokens = await oidc.authorizationCodeGrant(await get(), url, {
        expectedNonce: challenge.nonce,
        expectedState: challenge.state,
        pkceCodeVerifier: challenge.verifier,
        idTokenExpected: true,
        ...factorAge(challenge.destination, env.origin),
      });
      return tokens.claims();
    },
  };
}
function factorAge(destination, origin) {
  const params = new URL(destination, origin).searchParams;
  if (params.has("_reauth")) return { maxAge: 300 };
  if (!params.has("_factor")) return {};
  return { maxAge: params.get("_factor_primary") === "reuse" ? 1800 : 300 };
}
export function createApp(store, env, client = authClient(env)) {
  const mailer = env.mail ? createMailer(store, env.mail) : null;
  const authenticator = env.authenticatorKey ? accountAuthenticator(store, env.authenticatorKey) : null;
  const pasoFiFactorPath = "/account/pasofi-authenticator";
  const administerPasoFiStaff = pasoFiStaffAdministration(store, env);
  const answerStaffSession = staffSessions(store, env, authenticator, currentProductDecision);
  const sessionLookup = `SELECT s.*,a.email,a.status AS state FROM sessions s JOIN accounts a USING(id)
    WHERE hash=? AND expires>? AND a.status IN ('active','pending')`;
  const returns = env.registrationReturns ?? new Map();
  // Deleting the account needs a check within the last 5 minutes in this
  // browser session: a code from the authenticator, or, only for someone
  // without one, their password entered again.
  const deletionVerified = session => freshFactor(session.mfa_at, Date.now()) ||
    !authenticator?.enrolled(session.id) && Boolean(store.one("SELECT 1 FROM recent_sign_ins WHERE session_hash=? AND signed_in_at>?",
      session.hash, Date.now() - 300000));
  // "Open <product>" goes to the product itself; deployments without a
  // launch registry keep their reviewed return URL.
  const launchLink = (product, tier) => env.productLinks?.get(launchKey(product, tier)) ??
    returns.get(returnKey(product, "web", tier));
  // A product here accepts an authenticator code up to eight hours old, within
  // the Auth0 browser session where it was entered, for sign-in and refresh.
  // Internal staff tools always do. Another product opts in with
  // `factorSession: true` once it asks for a fresh code before sensitive
  // changes (docs/admin-sessions.md).
  const factorSession = (resource, product = resource.product) =>
    internalProducts.has(product) || resource.factorSession === true;
  // Resolve current grants without enrollment or any other registration write.
  // The same precedence governs issuance and a Farmer factor's start/finish.
  function currentProductDecision(actor, resource) {
    if (actor?.status !== "active") return null;
    let product = resource.product;
    if (resource.platformAdmin === true && store.activeGrant(actor.id, platformGrant)?.role === "administrator")
      return { user_id: actor.id, product, roles: ["administrator"], platform_administrator: true, require_mfa: true };
    // An explicit canonical decision, including removal, supersedes legacy membership.
    if (product === "internal-documents" &&
        !store.one("SELECT 1 FROM grants WHERE id=? AND product=?", actor.id, product)) {
      product = "engineering-documents";
    }
    const explicit = store.one("SELECT role,status FROM grants WHERE id=? AND product=?", actor.id, product);
    const managedAdministrator = store.activeProductAdministrator(actor.id, product);
    const assignedRole = explicit
      ? (explicit.status === "active" && explicit.role)
      : sharedRole(product, registrations(store.db, actor.id),
        ["admin", "administrator"].includes(resource.sharedAdminRole));
    const approvedStaff = product === "pasofi" && store.staffRequest(actor.id) === "active";
    const role = managedAdministrator || assignedRole === "administrator" ? "administrator"
      : approvedStaff && (!explicit || explicit.status === "active") && (!assignedRole || assignedRole === "customer")
        ? "agent" : assignedRole;
    if (!role || !products[product]?.includes(role) ||
        (!managedAdministrator && role === "administrator" && configurableAdminRoles.has(product) &&
          !["admin", "administrator"].includes(resource.sharedAdminRole))) return null;
    return {
      user_id: actor.id,
      product,
      roles: approvedStaff && role === "agent" && assignedRole === "customer" ? ["customer", role] : [role],
      ...(product === "portal" && role === "administrator" &&
        (!explicit || managedAdministrator && productAdministratorRequests(store.db, actor.id).get("portal") === "active")
        ? { portal_staff_registration: true } : {}),
      // Every privileged role requires recent MFA, including explicit grants.
      // An explicit product grant must never downgrade the authentication
      // requirements of the identical role inherited through registration.
      // Staff sign in with MFA too: every role of an internal tool and every
      // non-customer role of Mobile, which rejects staff tokens without it.
      ...(["administrator", "owner"].includes(role) || internalProducts.has(product) ||
        (product === "mobile" && role !== "customer") ||
        (product === "pasofi" && ["agent", "support"].includes(role))
        ? { require_mfa: true } : {}),
    };
  }
  function browserResumes(req) {
    return store.all("SELECT state,destination FROM registration_resumes WHERE hash=? AND expires>? ORDER BY expires DESC",
      digest(readCookie(req, "registration")), Date.now());
  }
  function signOut(req, sessionHash) {
    // The signing-out pages no longer offer Sign out.
    if (signedInPage.getStore()) signedInPage.getStore().csrf = null;
    store.atomic(() => {
      store.run("DELETE FROM sessions WHERE hash=?", sessionHash);
      store.run("DELETE FROM registration_resumes WHERE hash=?", digest(readCookie(req, "registration")));
    });
    // The signed-out page confirms the sign-out once, also after the provider round trip.
    const expiredCookies = [cookie("session", "", 0), cookie("registration", "", 0), cookie("signed-out", "1", 300)];
    if (!env.auth0LogoutEnabled) return redirect("/account", expiredCookies);
    const provider = new URL("oidc/logout", env.issuer);
    provider.search = new URLSearchParams({
      client_id: env.clientId,
      post_logout_redirect_uri: env.origin,
    });
    // Complete the same-origin form before navigating to the provider.
    const handoff = page("Signing out",
      '<p role="status">Finishing sign-out…</p><p class="fallback"><a class="primary" href="' + esc(provider.href) + '">Continue signing out</a></p>',
      200, false, provider.href);
    for (const expired of expiredCookies) handoff.headers.append("set-cookie", expired);
    handoff.headers.set("referrer-policy", "no-referrer");
    return handoff;
  }
  // One audience can serve several products of a sharing group. Auth0 has
  // validated a sign-in's redirect URI against the client, and an exact member
  // callback selects that product. A refresh has no redirect URI, so it can
  // name a member product instead. Anything else is the audience's own product.
  // The token names that one product, so each API keeps checking its own.
  function resourceFor(audience, redirectUri, refreshProduct) {
    const resource = typeof audience === "string" ? env.resources.get(audience) : undefined;
    return (typeof redirectUri === "string" &&
      resource?.members?.find(member => member.callbacks.includes(redirectUri))) ||
      (typeof refreshProduct === "string" && resource?.members?.find(member => member.product === refreshProduct)) ||
      resource;
  }
  const registeredResources = [...env.resources.values()].flatMap(resource => [resource, ...(resource.members ?? [])]);
  const connectedProducts = new Set(registeredResources.map(item => item.product));
  const requestedProducts = product => product === "intranet"
    ? [...intranet.keys()].filter(scope => connectedProducts.has(scope))
    : connectedProducts.has(product) && accountProducts.has(product) ? [product] : [];
  function accessEntry(url) {
    if (url.origin !== env.origin || url.pathname !== "/access") return null;
    const product = url.searchParams.get("product"), role = url.searchParams.get("role");
    if (url.searchParams.getAll("product").length !== 1 || url.searchParams.getAll("role").length !== 1 ||
        !requestedProducts(product).length ||
        (role !== "administrator" && !(role === "agent" && product === "pasofi"))) return null;
    return { product, role, path: accessPath(product, role) };
  }
  const adminEnabled = new Set(registeredResources
    .filter(resource => ["admin", "administrator"].includes(resource.sharedAdminRole))
    .map(resource => resource.product));
  function productPanels(session) {
    const tiers = registrations(store.db, session.id);
    const decisions = new Map(store.all(
      "SELECT product,status,role FROM grants WHERE id=?", session.id,
    ).map(row => [row.product, row]));
    const administrators = new Set(store.all(
      "SELECT product FROM product_administrators WHERE id=? AND status='active'", session.id,
    ).map(row => row.product));
    const requests = productAdministratorRequests(store.db, session.id);
    const rows = [];
    const intranetAreas = [];
    const additionalAccess = [];
    for (const [product, { name }] of accountProducts) {
      const legacy = product === "internal-documents" && decisions.get("engineering-documents");
      let decision = decisions.get(product) || legacy;
      const connected = connectedProducts.has(product);
      const inherited = connected && sharedRole(product, tiers, adminEnabled.has(product));
      if (!decision && inherited) decision = { status: "active", role: inherited };
      const administrator = administrators.has(product) ||
        (decision?.status === "active" && ["administrator", "owner"].includes(decision.role));
      const request = administrator ? "active" : requests.get(product);
      const entry = [product, { name }];
      if (connected && !decision && !administrator) additionalAccess.push(entry);
      // PasoFi staff access is asked for, and shown, beside the customer access.
      const staffStatus = product === "pasofi" && connected ? store.staffRequest(session.id) : undefined;
      const staffShown = staffStatus && staffStatus !== "deleted";
      if (!decision && !request && !staffShown) continue;
      const label = legacy && !decisions.has(product) ? "Internal Documents (Engineering)" : intranet.get(product) || name;
      const states = [];
      if (decision && (!administrator || !["administrator", "owner"].includes(decision.role))) {
        const status = decision.status === "active" && session.state === "pending" ? "pending" : decision.status;
        const copy = status === "active" ? "Approved · " + adminLabel(decision.role) :
          status === decision.status ? accessLabels[status] : "Waiting for account approval";
        states.push(pill(status, copy));
      }
      if (request) states.push(request === "active" && session.state === "pending"
        ? pill("pending", "Administrator access waiting for account approval")
        : pill(request, administratorLabels[request]));
      if (staffShown) states.push(pill(staffStatus, staffLabels[staffStatus]));
      const staffAction = product === "pasofi" && connected && !administrator && !["pending", "active"].includes(staffStatus)
        ? '<a class="text-action" href="' + esc(accessPath("pasofi", "agent")) + '">' +
          (staffShown ? "Request staff access again" : "Request staff access") + "</a>" : "";
      const destination = launchLink(product, administrator ? "admin" : "user");
      const open = connected && session.state === "active" && destination &&
        (administrator || decision?.status === "active")
        ? '<a class="open-product" href="' + esc(destination) + '">Open ' + esc(intranet.get(product) || name) + '</a>' : "";
      const summary = '<strong>' + esc(label) + '</strong>' +
        '<div class="product-states">' + states.join("") + "</div>" + open + staffAction;
      if (intranet.has(product)) intranetAreas.push('<div class="intranet-area" id="access-' + esc(product) + '">' + summary + '</div>');
      else rows.push('<li id="access-' + esc(product) + '">' + summary + "</li>");
    }
    if (intranetAreas.length) rows.unshift('<li id="access-intranet"><strong>' + intranetName +
      '</strong><div class="intranet-areas">' + intranetAreas.join("") + '</div></li>');
    const accountAccess = '<section class="account-panel panel-access" aria-labelledby="product-access"><div class="panel-head">' + tileIcon("products") + '<h2 id="product-access">Product access</h2></div>' +
      (rows.length ? '<ul class="products">' + rows.join("") + '</ul>'
        : "<p>You don’t use any Onesa products with this account yet. Ask for access below, or sign up from a product’s own website or app.</p>") +
      (additionalAccess.length ? post("/account/access", session.csrf, '<div class="actions">' +
        productSelect("Ask for access to another product", additionalAccess) + "<button>Request access</button></div>" +
        '<p class="muted hint">An administrator reviews each request. The result appears here.</p>') : "") +
      (tiers.size ? '<details><summary>Earlier sign-up requests</summary>' +
        [...tiers].map(([tier, status]) => "<p>" + (tier === "admin" ? "Administrator" : "User") + " · " +
          esc(accessLabels[status]) + "</p>").join("") + "</details>" : "") + "</section>";
    return accountAccess;
  }
  // What a deletion takes away: everything the dashboard shows as approved or
  // waiting, plus access it doesn't list, such as an administration role.
  function currentAccess(session) {
    const tiers = registrations(store.db, session.id);
    const grants = new Map(store.all(
      "SELECT product,status FROM grants WHERE id=?", session.id,
    ).map(row => [row.product, row.status]));
    const requests = productAdministratorRequests(store.db, session.id);
    const held = status => status === "active" || status === "pending";
    const names = [];
    for (const product of accountProducts.keys()) {
      const inherited = !grants.has(product) && !(product === "internal-documents" && grants.has("engineering-documents")) &&
        connectedProducts.has(product) && sharedRole(product, tiers, adminEnabled.has(product));
      if (held(grants.get(product)) || inherited || held(requests.get(product)) ||
          store.activeProductAdministrator(session.id, product) ||
          product === "pasofi" && held(store.staffRequest(session.id))) names.push(adminProductName(product));
    }
    for (const [product, status] of grants)
      if (!accountProducts.has(product) && held(status))
        names.push(product === platformGrant ? "Platform administration" : adminProductName(product));
    return [...new Set(names)];
  }
  async function handle(req) {
    const url = new URL(req.url),
      p = url.pathname,
      method = req.method;
    // Registration and access pages name their product in the address.
    useBrand(url.searchParams.get("product") === "internal-documents" ? "intranet" : url.searchParams.get("product"));
    if (url.origin !== env.origin) return page("Wrong address", "<p>This address isn’t part of your Onesa account.</p>" + nextStep(env.origin + "/account", "Open your Onesa account"), 400);
    if (p === "/health" && method === "GET")
      return Response.json({ status: "ok" });
    if (p === companyLockupPath && method === "GET")
      return new Response(companyLockup, { headers: { "content-type": "image/svg+xml; charset=utf-8" } });
    if (!store.currentFile())
      return new Response(null, { status: 503 });
    if (p === "/readyz" && method === "GET") {
      store.one("SELECT id FROM accounts LIMIT 1");
      return Response.json({ service: "onesa-identity", ready: true });
    }
    if (p === "/internal/pasofi/staff-administration") return administerPasoFiStaff(req);
    if (p === "/internal/staff-session" && method === "POST") return answerStaffSession(req);
    if (p === "/internal/email-verification" && method === "POST") {
      if (!compare(req.headers.get("authorization"), "Bearer " + env.policyKey))
        return new Response(null, { status: 401 });
      const { subject, client: requester } = await req.json();
      if (requester !== env.clientId || typeof subject !== "string" ||
          !/^auth0\|[A-Za-z0-9_-]{1,128}$/.test(subject))
        return new Response(null, { status: 403 });
      if (!env.verification) return new Response(null, { status: 503 });
      const account = store.lookup(env.issuer, subject);
      if (account && ["suspended", "rejected"].includes(account.status))
        return new Response(null, { status: 403 });
      const now = Date.now();
      const claimed = store.atomic(() => {
        store.run("DELETE FROM verification_email_limit WHERE next<=?", now);
        return store.run("INSERT OR IGNORE INTO verification_email_limit VALUES (?,?)",
          digest(subject), now + 600000).changes;
      });
      if (!claimed) return new Response(null, { status: 429 });
      try {
        if (await sendVerificationEmail(env.verification, subject, env.clientId))
          return new Response(null, { status: 202 });
      } catch {
        // Delivery is ambiguous after an upstream timeout. Retain the cooldown.
      }
      return new Response(null, { status: 503 });
    }
    if (["/internal/pasofi-authenticator/start", "/internal/pasofi-authenticator/finish"].includes(p) && method === "POST") {
      if (!authenticator || !compare(req.headers.get("authorization"), "Bearer " + env.policyKey))
        return new Response(null, { status: 401 });
      const { subject, clientId, audience, receipt, state, continuation, allowEnrollment, purpose, nonce, redirectUri, session,
        trust, passwordChangedAt, bindBrowser, browserReceipt, renewalSession } = await req.json();
      const resource = resourceFor(audience, redirectUri);
      const actor = typeof subject === "string" && subject.length <= 512 && store.lookup(env.issuer, subject);
      if (!actor || actor.status !== "active" || !resource?.clients.includes(clientId))
        return new Response(null, { status: 403 });
      const farmerFactor = purpose === farmerMfaPurpose;
      if (farmerFactor) {
        if (resource.product !== "farmer" || typeof nonce !== "string" || !/^[A-Za-z0-9_-]{32,128}$/.test(nonce) ||
            currentProductDecision(actor, resource)?.product !== "farmer" || receipt !== undefined ||
            p.endsWith("/start") && continuation !== "state") return new Response(null, { status: 403 });
      } else if (purpose !== undefined || nonce !== undefined ||
          // Every privileged product role (and a platform administrator) verifies
          // with this authenticator; Auth0 offers no free second factor here.
          (resource.product !== "pasofi" && currentProductDecision(actor, resource)?.require_mfa !== true))
        return new Response(null, { status: 403 });
      const context = { product: resource.product, purpose, nonce };
      const now = Date.now();
      if (p.endsWith("/start")) {
        // A password changed since a browser was trusted ends that trust.
        if (Number.isSafeInteger(passwordChangedAt) && passwordChangedAt > 0 && passwordChangedAt <= now + 300000)
          authenticator.forgetTrustBefore(actor.id, passwordChangedAt);
        // The Action marks an ordinary sign-in; a step-up never is one. A
        // trusted browser never stands in for a Farmer sensitive action. On
        // PasoFi every staff role may trust a browser (the owner asked for
        // it on agent sign-in too); the box starts unticked and warns against
        // shared computers. Someone with no PasoFi staff role is never offered it.
        context.trust = trust === "sign-in" && !farmerFactor && (resource.product !== "pasofi" ||
          (currentProductDecision(actor, resource)?.roles ?? []).some(role => pasofiTrustRoles.has(role)));
        // This Action returns the browser's receipt, so the step may insist on it.
        context.bindBrowser = bindBrowser === true;
        return Response.json({ ticket: authenticator.startPasoFi(actor.id, clientId, audience, now, continuation, allowEnrollment, context) });
      }
      if ([receipt, browserReceipt].some(value => value !== undefined && (typeof value !== "string" || !/^[\w-]{43}$/.test(value))) ||
          typeof state !== "string" || !/^[\w.~\-]{16,1024}$/.test(state))
        return new Response(null, { status: 403 });
      context.browserReceipt = browserReceipt;
      const proof = authenticator.finishPasoFi(actor.id, clientId, audience, state, receipt, now, context);
      if (!proof) return new Response(null, { status: 403 });
      // Internal staff tools, and products that opted in, reuse this code for
      // the rest of the same Auth0 browser session (eight hours at most). Every
      // other product still asks at each sign-in, because its own checks want
      // proof under five minutes. The name the Action gave this one sign-in is
      // remembered beside the browser session, for its own renewals.
      if (!farmerFactor && factorSession(resource)) for (const name of [session, renewalSession])
        authenticator.rememberStaffFactor(actor.id, name, proof.verified_at, now);
      return Response.json({ mfaTime: Math.floor(proof.verified_at / 1000) });
    }
    if (p === pasoFiFactorPath && ["GET", "POST"].includes(method)) {
      if (!authenticator) return page("Authenticator check unavailable", "<p>The authenticator check isn’t available right now. Wait a minute, then sign in again.</p>" +
        nextStep("/account", "Open your Onesa account"), 503);
      const now = Date.now();
      if (method === "GET" && url.searchParams.has("ticket")) {
        const ticket = url.searchParams.get("ticket");
        const state = url.searchParams.get("state") ?? "";
        if (url.searchParams.getAll("ticket").length === 1 && url.searchParams.getAll("state").length === 1 &&
            /^[\w-]{43}$/.test(ticket) && /^[\w.~\-]{16,1024}$/.test(state)) {
          const browser = authenticator.bindPasoFi(ticket, state, now);
          if (browser) return redirect(pasoFiFactorPath, [cookie("pasofi-authenticator", browser, 300)]);
        }
        return stepExpired();
      }
      const browser = readCookie(req, "pasofi-authenticator");
      const flow = authenticator.showPasoFi(browser, now);
      // All products share this endpoint. After the cookie expires, the form
      // can select a fixed help link only. A live flow always owns the product.
      if (!flow) return stepExpired(400, method === "POST" && url.search === "?product=pasofi");
      const product = flow.product ?? env.resources.get(flow.audience)?.product;
      useBrand(product);
      const isPasoFi = product === "pasofi";
      const formPath = isPasoFi ? pasoFiFactorPath + "?product=pasofi" : pasoFiFactorPath;
      const isFarmer = product === "farmer" && flow.purpose === farmerMfaPurpose;
      const knownName = isPasoFi ? "PasoFi" : isFarmer ? "Onesa Farmer" : accountProducts.get(product)?.name;
      const productName = knownName ?? "your app";
      // Chromium applies the verification form's CSP to its HTTP redirects. A
      // new document starts the provider return as a GET. The continue URL
      // works once. A click while the automatic return is still loading opens
      // it a second time, and Auth0's error page then replaces the app's
      // answer. The link stays hidden until the automatic return has had ten
      // seconds. The receipt in it shows that this browser did the code step.
      const returning = ({ state, browserReceipt }, status, cookies) => {
        const next = new URL("/continue", env.issuer);
        next.searchParams.set("state", state);
        if (browserReceipt) next.searchParams.set("onesa_browser_receipt", browserReceipt);
        const response = page("Returning to " + productName,
          '<p role="status">' + esc(status) + '</p>' +
          '<div class="fallback"><p class="muted">Still on this page?</p>' +
          '<a class="primary" rel="noreferrer" href="' + esc(next.href) + '">Continue to ' + esc(productName) + '</a></div>',
          200, false, next.href);
        response.headers.set("referrer-policy", "no-referrer");
        response.headers.append("set-cookie", cookie("pasofi-authenticator", "", 0));
        for (const value of cookies) response.headers.append("set-cookie", value);
        return response;
      };
      // A browser trusted for this account finishes an ordinary sign-in at
      // once, without a code.
      if (method === "GET" && flow.trustEligible) {
        const trusted = authenticator.completeTrusted(browser, readCookie(req, "trusted-browser"), now);
        if (trusted) return returning(trusted,
          "You trusted this browser, so you don’t need a code. Taking you back to " + productName + ".", []);
      }
      if (!flow.enrolled && !flow.setupKey) {
        // A first authenticator is added only right after a password. Account
        // security adds it for a sign-in that reused a session or another login.
        if (!isPasoFi) return page("Set up your authenticator first",
          "<p>Signing in to " + esc(productName) + " needs an authenticator app. Add one in your Onesa account, then sign in to " +
          esc(productName) + " again.</p>" + nextStep("/login?return=%2Faccount%23account-security", "Add an authenticator app"), 403);
        if (flow.continuation === "state") return page("Start a fresh PasoFi sign-in",
          '<p>Confirm your sign-in from PasoFi before adding an authenticator.</p><a class="primary" href="https://pasofi.mobile.onesa.eu/#staff">Return to PasoFi Staff</a>', 403);
        return page("Set up your authenticator first",
          "<p>PasoFi Staff needs an authenticator app. Add one in your Onesa account (the same account you use for PasoFi Staff), then sign in again.</p>" +
          nextStep("/login?return=%2Faccount%23account-security", "Add an authenticator app"), 403);
      }
      let feedback = "";
      if (method === "POST") {
        const input = new URLSearchParams(await req.text());
        if (req.headers.get("origin") !== env.origin || !compare(input.get("csrf"), flow.csrf))
          return stepExpired(403, isPasoFi);
        const submitted = input.get("code") ?? "";
        const outcome = authenticator.verifyPasoFi(browser, submitted, now);
        if (outcome.status === "expired") return stepExpired(400, isPasoFi);
        if (outcome.status === "verified") {
          const next = new URL("/continue", env.issuer);
          next.searchParams.set("state", outcome.state);
          const trustCookies = [];
          if (input.getAll("trustBrowser").length === 1 && input.get("trustBrowser") === "yes" && outcome.trustable) {
            const token = authenticator.trustBrowser(outcome.id, browserLabel(req.headers.get("user-agent")), now);
            if (token) trustCookies.push(trustedBrowserCookie([token, ...trustedBrowserTokens(readCookie(req, "trusted-browser"))]));
          }
          if (!outcome.receipt) return returning(outcome,
            (trustCookies.length ? "Your authenticator was verified, and this browser is trusted for 30 days. "
              : "Your authenticator was verified. ") + "Taking you back to " + productName + ".", trustCookies);
          const response = page("Authenticator verified",
            '<form method="post" action="' + esc(next.href) + '">' +
            hidden("onesa_factor_receipt", outcome.receipt) +
            '<button class="primary">Continue to ' + esc(isPasoFi ? "PasoFi Staff" : productName) + '</button></form>');
          response.headers.set("referrer-policy", "no-referrer");
          response.headers.append("set-cookie", cookie("pasofi-authenticator", "", 0));
          for (const value of trustCookies) response.headers.append("set-cookie", value);
          return response;
        }
        if (outcome.status === "limited") return page(outcome.wait ? "Wait before trying again" : "Start this sign-in again",
          "<p>Too many wrong codes were entered. " + (outcome.wait ? "For your security, wait ten minutes, then sign in again."
            : "Go back to " + esc(productName) + " and sign in again.") + "</p>" + lostAuthenticator(), 429);
        feedback = codeFeedback(submitted);
      }
      return page(flow.setupKey ? (isPasoFi ? "Set up your PasoFi authenticator"
        : knownName ? "Set up your authenticator for " + knownName : "Set up your authenticator")
        : (isPasoFi ? "Verify PasoFi staff sign-in" : isFarmer ? "Verify your Onesa Farmer action" : "Enter your authenticator code"),
        (flow.setupKey ? "" : '<p>Open your authenticator app and enter the 6-digit code it shows for Onesa.</p>') +
        signedInAs(flow.email) +
        authenticatorSetup(flow.email, flow.setupKey) + feedback + '<div class="authenticator-verification">' +
        post(formPath, flow.csrf,
          '<label>6-digit code<input name="code" required pattern="[0-9]{6}" maxlength="6" inputmode="numeric" autocomplete="one-time-code"></label>' +
          (flow.trustEligible
            ? '<label class="trust-browser"><input type="checkbox" name="trustBrowser" value="yes">' +
              '<span>Trust this browser for 30 days</span></label>' +
              '<p class="muted trust-browser-hint">You won’t need a code to sign in here. Don’t tick this on a shared computer.</p>'
            : "") +
          '<button class="primary">Verify and continue</button>') + '</div>' +
        (flow.setupKey ? "" : backupEntry(formPath, flow.csrf, "Verify backup code") + lostAuthenticator()), feedback ? 400 : 200);
    }
    if (p === "/internal/signup-entry" && method === "POST") {
      if (!compare(req.headers.get("authorization"), "Bearer " + env.policyKey))
        return new Response(null, { status: 401 });
      const { client, redirectUri } = await req.json();
      // Auth0's hosted sign-up can leave out the callback. It has then already
      // matched it to the client's own allowlist, so the client is enough.
      const registered = registeredResources.some(resource => redirectUri === undefined
        ? typeof client === "string" && resource.enrollmentCallbacks?.some(callback => callback.client === client)
        : enrollmentCallback(resource, client, redirectUri));
      return new Response(null, { status: registered ? 204 : 403 });
    }
    if (p === "/internal/decision" && method === "POST") {
      if (!compare(req.headers.get("authorization"), "Bearer " + env.policyKey))
        return new Response(null, { status: 401 });
      const { subject, audience, client: clientId, enrollment, authenticationIntent, redirectUri, refreshProduct, session } = await req.json();
      if (typeof subject !== "string" || subject.length > 512 || !subject)
        return new Response(null, { status: 403 });
      let actor = store.lookup(env.issuer, subject);
      if (actor && ["suspended", "rejected"].includes(actor.status))
        return new Response(null, { status: 403 });
      if (
        clientId === env.clientId &&
        (!audience || audience === new URL("userinfo", env.issuer).href)
      )
        return Response.json({ selfservice: true });
      const resource = resourceFor(audience, redirectUri ?? enrollment?.redirectUri, refreshProduct);
      if (!resource || !resource.clients.includes(clientId))
        return new Response(null, { status: 403 });
      let product = resource.product;
      if (authenticationIntent === "infrastructure-admin") {
        if (actor?.status !== "active" || product !== "portal" || !/^auth0\|[A-Za-z0-9_-]{1,128}$/.test(subject))
          return new Response(null, { status: 403 });
        // The dashboard accepts an active assigned grant, independently of shared registration tiers.
        const directRole = store.activeGrant(actor.id, product)?.role;
        const assignedAdmin = store.activeProductAdministrator(actor.id, product) ||
          (resource.platformAdmin === true && store.activeGrant(actor.id, platformGrant)?.role === "administrator");
        const role = assignedAdmin ? "administrator" : directRole;
        return ["administrator", "owner"].includes(role)
          ? Response.json({ user_id: actor.id, product, roles: [role], infrastructure_grant: "assigned" })
          : new Response(null, { status: 403 });
      }
      const platformAdministrator = resource.platformAdmin === true &&
        store.activeGrant(actor?.id ?? "", platformGrant)?.role === "administrator";
      if (platformAdministrator) return Response.json({
        user_id: actor.id, product, roles: ["administrator"], platform_administrator: true, require_mfa: true,
      });
      const farmerStepUp = product === "farmer" && authenticationIntent === farmerMfaPurpose;
      if (!farmerStepUp && enrollment?.verified === true && enrollment.protocol === "oidc-basic-profile" &&
          enrollmentCallback(resource, clientId, enrollment.redirectUri) &&
          (!actor || !store.one("SELECT 1 FROM grants WHERE id=? AND product=?", actor.id, product))) {
        try {
          actor = store.register(env.issuer, subject, enrollment.email, "", "user", product,
            { client: clientId, subject });
        } catch (error) {
          if (error instanceof Rejected) return new Response(null, { status: 403 });
          throw error;
        }
      }
      const decision = currentProductDecision(actor, resource);
      if (!decision) return new Response(null, { status: 403 });
      // A code verified earlier in this same Auth0 browser session stands for
      // the session, on a sign-in and on a refresh of its tokens, for an
      // internal staff tool or a product that opted in. Platform
      // administrators returned above and always verify again.
      const factorTime = decision.require_mfa === true && decision.platform_administrator !== true &&
        factorSession(resource, decision.product) && authenticator?.staffFactor(actor.id, session, Date.now());
      return Response.json(factorTime
        ? { ...decision, factor_time: Math.floor(factorTime / 1000), factor_session: true } : decision);
    }
    if (p === "/account/registration/resume" && method === "GET") {
      const resumes = browserResumes(req);
      if (resumes.length === 1) return redirect(verificationRetryPath(resumes[0].destination, env.origin));
      if (resumes.length > 1) return page("Continue registration", "<p>You started more than one sign-up in this browser. Choose the one to finish.</p><ul>" + resumes.map(({ destination }) => {
        const target = new URL(destination, env.origin).searchParams;
        const entry = target.get("entry");
        const productName = entry === infrastructureEntry ? "IT Infrastructure Dashboard"
          : entry === pasofiHotspotEntry ? "PasoFi hotspot" : accountProducts.get(target.get("product"))?.name;
        const where = { web: "on the web", ios: "in the iPhone or iPad app", android: "in the Android app" }[target.get("platform")];
        const label = productName + (target.get("enrollment") === "admin" ? " administrator" : "") + " sign-up" + (where ? " " + where : "");
        return '<li><a class="text-action" href="' + esc(verificationRetryPath(destination, env.origin)) + '">' + esc(label) + "</a></li>";
      }).join("") + "</ul>");
      return redirect("/account");
    }
    const login = [
      "/login",
      "/register",
      "/step-up",
      "/verify-factor",
      "/confirm-sign-in",
    ].includes(p);
    if (login && method === "GET") {
      const invitations = url.searchParams.getAll("invite");
      if (invitations.length && (invitations.length > 1 || !/^[\w-]{43}$/.test(invitations[0]))) return invitationIncomplete();
      const token = secret(),
        state = oidc.randomState(),
        nonce = oidc.randomNonce(),
        verifier = oidc.randomPKCECodeVerifier();
      const requestedReturn = url.searchParams.get("return") || (p === "/step-up" ? "/admin" : "/account");
      const returnUrl = URL.parse(requestedReturn, env.origin) ?? new URL("/account", env.origin);
      const access = accessEntry(returnUrl);
      const requestedProduct = returnUrl.searchParams.get("product") || "";
      useBrand(requestedProduct);
      let destination = returnUrl.origin === env.origin && returnUrl.pathname === "/admin" &&
        (!requestedProduct || Object.hasOwn(products, requestedProduct))
          ? "/admin" + (requestedProduct ? "?product=" + encodeURIComponent(requestedProduct) : "")
          : "/account";
      if (access) destination = access.path;
      if (returnUrl.origin === env.origin && returnUrl.pathname === "/account" && accountSections.has(returnUrl.hash))
        destination += returnUrl.hash;
      // Account deletion asks the person to confirm who they are first.
      if ((returnUrl.origin === env.origin && returnUrl.pathname === deletionPath) || p === "/confirm-sign-in")
        destination = deletionPath;
      // Creating backup codes needs a code from the app just before.
      if (returnUrl.origin === env.origin && returnUrl.pathname === backupCodesPath && p === "/verify-factor")
        destination = backupCodesPath;
      // So does replacing the authenticator app.
      if (returnUrl.origin === env.origin && returnUrl.pathname === replaceAuthenticatorPath && p === "/verify-factor")
        destination = replaceAuthenticatorPath;
      if (p === "/login" && returnUrl.origin === env.origin && returnUrl.pathname === "/account" &&
          returnUrl.searchParams.get("_signup") === "1") destination = "/account?_signup=1";
      const invitation = url.searchParams.get("invite");
      if (invitation && /^[\w-]{43}$/.test(invitation))
        destination = access?.role === "agent" ? access.path + "&invite=" + invitation
          : "/account?invite=" + invitation;
      if (p === "/register" && !invitation && !url.searchParams.has("product") && !url.searchParams.has("audience") && !access)
        destination = "/account?_signup=1";
      const entry = url.searchParams.get("entry");
      const hotspot = entry === pasofiHotspotEntry;
      if ((p === "/register" && !access && destination !== "/account?_signup=1") ||
          (p === "/login" && (url.searchParams.has("audience") || entry !== null))) {
        const tier = url.searchParams.get("audience") ?? "user";
        if (!["user", "admin"].includes(tier) || url.searchParams.getAll("audience").length > 1)
          return page("This sign-up link doesn’t work", "<p>The link is incomplete. Go back to the app or website and choose Sign up again.</p>" + nextStep("/account", "Open your Onesa account"), 400);
        const stored = new URL(hotspot ? "/account" : destination, env.origin);
        stored.searchParams.set("enrollment", tier);
        if (url.searchParams.has("product") || url.searchParams.has("platform") || entry !== null) {
          const product = url.searchParams.get("product"), platform = url.searchParams.get("platform") ?? "web";
          if (!accountProducts.has(product) || !["web", "ios", "android"].includes(platform) ||
              url.searchParams.getAll("product").length !== 1 || url.searchParams.getAll("platform").length > 1 ||
              (entry !== null && (url.searchParams.getAll("entry").length !== 1 ||
                !isRegistrationEntry(product, platform, tier, entry))))
            return page("This sign-up link doesn’t work", "<p>The link names an app we don’t recognise. Go back to the app or website and choose Sign up again.</p>" + nextStep("/account", "Open your Onesa account"), 400);
          if (!returns.has(returnKey(product, platform, tier, entry)) ||
              (hotspot && !connectedProducts.has(product)))
            return page("Sign-up isn’t open yet", "<p>Sign-up for this app isn’t available yet. You can still create an Onesa account and ask for access later.</p>" + nextStep("/register", "Create an Onesa account"), 503);
          stored.searchParams.set("product", product);
          stored.searchParams.set("platform", platform);
          if (entry !== null) stored.searchParams.set("entry", entry);
        }
        destination = stored.pathname + stored.search;
      }
      const params = {
        response_type: "code",
        redirect_uri: env.origin + "/callback",
        scope: "openid email profile",
        state,
        nonce,
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
        code_challenge_method: "S256",
      };
      // The hosted sign-in page (auth0/branding/universal-login.liquid) wears
      // the product's look when Account starts the flow on its behalf.
      const look = currentBrand().product;
      if (look) params["ext-onesa-product"] = look;
      if (p === "/register") {
        params.screen_hint = "signup";
        params.prompt = "login";
        if (env.connection) params.connection = env.connection;
      }
      const emailVerification = p === "/login" ? url.searchParams.get("email_verification") : null;
      if (emailVerification === "resend" && env.verification) {
        params.prompt = "login";
        params.max_age = "0";
        params.onesa_email_verification = "resend";
      }
      if (p === "/step-up" || p === "/verify-factor") {
        const now = Date.now();
        const sessionHash = digest(readCookie(req, "session"));
        const signedIn = authenticator && store.one(sessionLookup, sessionHash, now);
        if (signedIn?.state === "active" && authenticator.enrolled(signedIn.id)) {
          const attempt = authenticator.start(sessionHash, signedIn.id, destination, now);
          return redirect("/account/authenticator", [cookie("authenticator", attempt, 300)]);
        }
        const reuse = signedIn?.state === "active" && url.searchParams.get("confirm_sign_in") !== "1";
        params.prompt = reuse ? "none" : "login";
        params.max_age = reuse ? "1800" : "0";
        params.acr_values =
          "http://schemas.openid.net/pape/policies/2007/06/multi-factor";
        const target = new URL(destination, env.origin);
        target.searchParams.set("_factor", p);
        if (reuse) target.searchParams.set("_factor_primary", "reuse");
        destination = target.pathname + target.search + target.hash;
      }
      if (p === "/confirm-sign-in") {
        params.prompt = "login";
        params.max_age = "0";
        destination += "?_reauth=1";
      }
      const location = await client.authorize(params);
      // A first signup can wait for the inbox inside the hosted transaction.
      const flowSeconds = p === "/register" ? 900 : 300;
      const cookies = [cookie("flow-" + state, token, flowSeconds)];
      const started = store.atomic(() => {
        const target = new URL(destination, env.origin);
        const productEnrollment = target.searchParams.has("enrollment") && target.searchParams.has("product");
        const resumes = productEnrollment ? browserResumes(req) : [];
        // Resume the hotspot flow only in the browser holding its registration receipt.
        if (hotspot && p === "/login" &&
            !resumes.some(resume => resume.destination === destination))
          return false;
        const now = Date.now();
        store.run("DELETE FROM challenges WHERE expires<=?", now);
        store.run("INSERT INTO challenges VALUES(?,?,?,?,?,?)",
          digest(token), state, nonce, verifier, destination, now + flowSeconds * 1000);
        if (productEnrollment) {
          const resume = resumes.length ? readCookie(req, "registration") : secret();
          const browserHash = digest(resume);
          store.run("DELETE FROM registration_resumes WHERE expires<=? OR (hash=? AND destination=?)", now, browserHash, destination);
          store.run("INSERT INTO registration_resumes VALUES(?,?,?,?)", browserHash, state, destination, now + 86400000);
          cookies.push(cookie("registration", resume, 86400));
        }
        return true;
      });
      if (!started) return page("Start again from the hotspot", "<p>Finish signing up on the same phone or computer you started on. Connect to the PasoFi hotspot and choose Sign up again.</p>", 400);
      return redirect(location, cookies);
    }
    if (p === "/callback" && method === "GET") {
      const state = url.searchParams.get("state") || "";
      const stateCookie = /^[A-Za-z0-9_-]{32,128}$/.test(state) && readCookie(req, "flow-" + state);
      const flow = store.one(
        "DELETE FROM challenges WHERE hash=? AND state=? AND expires>? RETURNING *",
        digest(stateCookie || readCookie(req, "flow")),
        state,
        Date.now(),
      );
      if (!flow) {
        const resume = browserResumes(req).find(candidate => candidate.state === state);
        const retry = resume ? retryPath(resume.destination, env.origin) : "/login";
        return page("Sign-in took too long", "<p>The sign-in expired or was finished in another tab. Start again; it only takes a moment.</p>" + nextStep(retry, "Sign in again"), 400);
      }
      // Problems on the way back wear the look and support line of the
      // product the person signed up for.
      const flowProduct = new URL(flow.destination, env.origin).searchParams.get("product");
      useBrand(flowProduct === "internal-documents" ? "intranet" : flowProduct);
      const oauthError = url.searchParams.get("error");
      if (["login_required","interaction_required","consent_required"].includes(oauthError) &&
          new URL(flow.destination, env.origin).searchParams.get("_factor_primary") === "reuse") {
        const retry = new URL(retryPath(flow.destination, env.origin), env.origin);
        retry.searchParams.set("confirm_sign_in", "1");
        return page("Confirm your sign-in",
          '<p>Before you add your first authenticator, confirm your password once.</p><a class="primary" href="' +
          esc(retry.pathname + retry.search) + '">Confirm sign-in</a>', 401);
      }
      if (oauthError)
        return signInFailure(
          oauthError,
          url.searchParams.get("error_description") || "",
          flow.destination,
          env,
        );
      let identity;
      try {
        identity = await client.redeem(url, flow);
      } catch (error) {
        // Do not expose provider details or credentials in the browser.
        const reference = failureReference();
        logSignInFailure(reference, "token_exchange_or_oidc_validation", error?.name || "Error");
        return signInFailed("Sign-in didn’t work", "We couldn’t confirm your sign-in. Wait a minute, then try again.",
          retryPath(flow.destination, env.origin), 503, reference);
      }
      if (
        identity?.iss !== env.issuer || typeof identity.sub !== "string" || !identity.sub ||
        identity.sub.length > 512
      )
        return signInFailed("Sign-in didn’t work", "We couldn’t confirm who signed in. Try again.",
          retryPath(flow.destination, env.origin), 502);
      if (identity.email_verified !== true)
        return verificationPage(flow.destination, env, "required");
      // Another account may still be signed in here; its own token signs it out.
      const signOutToken = () => store.one(sessionLookup, digest(readCookie(req, "session")), Date.now())?.csrf ?? "";
      if (["suspended", "rejected"].includes(store.lookup(env.issuer, identity.sub)?.status)) return accountUnusable(signOutToken());
      const target = new URL(flow.destination, env.origin);
      const requiresFactor = target.searchParams.has("_factor");
      const confirmsSignIn = target.searchParams.has("_reauth");
      target.searchParams.delete("_reauth");
      target.searchParams.delete("_factor");
      target.searchParams.delete("_factor_primary");
      const now = Date.now();
      const factor = identity[mfaClaim] * 1000;
      const factorVerified = Number.isSafeInteger(identity[mfaClaim]) && freshFactor(factor, now);
      const startedAt = Math.floor((flow.expires - 300000) / 1000) * 1000;
      if (requiresFactor && (!factorVerified || factor < startedAt)) {
        const sessionHash = digest(readCookie(req, "session"));
        const previous = store.one(sessionLookup, sessionHash, now);
        const verified = store.lookup(env.issuer, identity.sub);
        if (authenticator && previous && verified?.id === previous.id && previous.state === "active") {
          const attempt = authenticator.start(sessionHash, previous.id, target.pathname + target.search + target.hash, now);
          const cookies = [cookie("authenticator", attempt, 300)];
          if (stateCookie) cookies.push(cookie("flow-" + state, "", 0));
          return redirect("/account/authenticator", cookies);
        }
        // Without an Account session the check can't start here: sign in first.
        if (!previous) {
          const back = target.pathname + target.search + target.hash;
          return page("Sign in first", "<p>Your Onesa account session has ended. Sign in, then enter your authenticator code.</p>" +
            nextStep("/login?return=" + encodeURIComponent([backupCodesPath, replaceAuthenticatorPath].includes(back)
              ? "/account#account-security" : back), "Sign in"), 403);
        }
        return factorVerification(
          "Second factor not verified",
          retryPath(flow.destination, env.origin),
          "We couldn’t confirm your authenticator code. Use the same account you’re signed in to here, then try again.",
        );
      }
      const product = target.searchParams.get("product");
      useBrand(product);
      const tier = target.searchParams.get("enrollment");
      const accessRequest = accessEntry(target);
      const ordinarySignup = target.searchParams.get("_signup") === "1";
      target.searchParams.delete("_signup");
      const destination = product && tier && returns.get(returnKey(
        product, target.searchParams.get("platform"), tier, target.searchParams.get("entry"),
      ));
      if (product && tier && !destination)
        return page("Sign-up isn’t open yet", "<p>Your Onesa account is ready, but this app isn’t accepting sign-ups yet.</p>" + nextStep("/account", "Open your Onesa account"), 503);
      const invitedAgent = accessRequest?.role === "agent" && target.searchParams.has("invite") &&
        !store.lookup(env.issuer, identity.sub);
      let user;
      try {
        user = store.register(
          env.issuer,
          identity.sub,
          identity.email,
          target.searchParams.get("invite") || "",
          accessRequest || ordinarySignup ? undefined : tier,
          destination ? product : null,
          undefined,
          Boolean(accessRequest) || ordinarySignup || (tier === "user" && Boolean(destination)),
        );
      } catch (error) {
        if (error instanceof Rejected) return signInRefused(error.message, signOutToken());
        throw error;
      }
      target.searchParams.delete("enrollment");
      if (invitedAgent) store.requestProductStaff(user.id);
      const session = secret(),
        csrf = secret();
      store.atomic(() => {
        store.run("DELETE FROM sessions WHERE expires<=? OR hash=?", now, digest(readCookie(req, "session")));
        store.run(
          "INSERT INTO sessions VALUES(?,?,?,?,?)",
          digest(session),
          user.id,
          csrf,
          now + 1800000,
          factorVerified ? factor : 0,
        );
        // The password counts as just entered only if Auth0 asked for it
        // during this very flow (prompt=login, max_age=0).
        const signedInAt = identity.auth_time * 1000;
        if (confirmsSignIn && Number.isSafeInteger(identity.auth_time) &&
            signedInAt >= startedAt && signedInAt <= now + 60000)
          store.run("INSERT INTO recent_sign_ins VALUES(?,?)", digest(session), now);
      });
      if (accessRequest?.role === "agent") target.searchParams.delete("invite");
      const cookies = [cookie("session", session, 1800)];
      if (stateCookie) cookies.push(cookie("flow-" + state, "", 0));
      if (digest(readCookie(req, "flow")) === flow.hash) cookies.push(cookie("flow", "", 0));
      if (destination) {
        const consumed = store.run("DELETE FROM registration_resumes WHERE hash=? AND state=?",
          digest(readCookie(req, "registration")), flow.state);
        if (consumed.changes && !browserResumes(req).length) cookies.push(cookie("registration", "", 0));
      }
      return redirect(destination || (target.pathname + target.search + target.hash), cookies);
    }
    const sessionHash = digest(readCookie(req, "session"));
    const session = store.one(sessionLookup, sessionHash, Date.now());
    if (session && signedInPage.getStore()) Object.assign(signedInPage.getStore(), {
      csrf: session.csrf,
      administration: ["identity", platformGrant].some(product => store.activeGrant(session.id, product)?.role === "administrator"),
    });
    if (p === "/access" && ["GET", "POST"].includes(method)) {
      const entry = accessEntry(url);
      if (!entry) return page("This access link doesn’t work", "<p>The link is incomplete or no longer offered. You can ask for access to Onesa products from your account.</p>" + nextStep("/account#product-access", "Open your Onesa account"), 404);
      const { product, role, path } = entry;
      const staff = role === "agent";
      const label = staff ? "staff" : "administrator";
      const products = requestedProducts(product);
      const name = product === "intranet" ? intranetName : adminProductName(product);
      const title = name + " " + label + " access";
      const next = "?return=" + encodeURIComponent(path);
      const explain = "<p>" + (staff ? "Staff access lets you serve PasoFi customers. " : "Administrator access lets you manage " + esc(name) + ". ") +
        (session ? "Send your request and an existing administrator reviews it." :
          "Sign in with the Onesa account you use for work, then send your request. An existing administrator reviews it.") + "</p>";
      if (!session) return page(title, explain +
        '<div class="actions"><a class="primary" href="/login' + esc(next) + '">Sign in</a>' +
        '<a href="/register' + esc(next) + '">Create an Onesa account</a></div>', method === "GET" ? 200 : 401);
      if (method === "POST") {
        const form = new URLSearchParams(await req.text());
        if (req.headers.get("origin") !== env.origin || !compare(form.get("csrf"), session.csrf))
          return page("Please try again", "<p>This page was open too long, so we couldn’t send your request.</p>" + nextStep(path, "Reload and try again"), 403);
        if (staff) store.requestProductStaff(session.id);
        else store.requestRegistration(session.id, "admin", ...products);
        return redirect(path);
      }
      const productReturn = env.productLinks?.get(launchKey(products[0], "admin")) ??
        (product === "pasofi" ? "https://pasofi.mobile.onesa.eu/admin" : returns.get(returnKey(products[0], "web", "admin")) ?? "/account");
      const statuses = staff ? [["pasofi", store.staffRequest(session.id) ??
        (["agent", "support", "administrator"].includes(store.activeGrant(session.id, "pasofi")?.role) ||
         store.activeProductAdministrator(session.id, "pasofi") ? "active" : null)]] :
        products.map(scope => [scope, store.activeProductAdministrator(session.id, scope) ||
          ["administrator", "owner"].includes(store.activeGrant(session.id, scope)?.role) ? "active" :
          productAdministratorRequests(store.db, session.id).get(scope)]);
      const saved = statuses.filter(([, status]) => status && status !== "deleted");
      const pending = saved.some(([, status]) => status === "pending");
      // Staff access that was removed or declined can be asked for again.
      const ended = staff && saved.some(([, status]) => ["revoked", "rejected"].includes(status));
      // Name the account this request belongs to; Sign out in the header switches it.
      return page(title, signedInAs(session.email) +
        (saved.length ? '<ul class="status-list">' + saved.map(([scope, status]) => "<li>" +
          (statuses.length > 1 ? "<strong>" + esc(adminProductName(scope)) + "</strong> " : "") +
          pill(status, accessLabels[status]) + "</li>").join("") + "</ul>" : explain) +
        (pending ? "<p>Your request has been sent. An administrator reviews it; the result shows here and in your Onesa account.</p>" : "") +
        (ended ? "<p>You can ask for staff access again. An administrator reviews the new request.</p>" : "") +
        (saved.length < statuses.length || ended ? post(esc(path), session.csrf,
          '<button class="primary">Request ' + label + ' access' + (ended ? ' again' : '') + '</button>') : "") +
        '<p class="actions"><a href="' + esc(productReturn) + '">Go to ' + esc(name) + '</a><a href="/account">Your Onesa account</a></p>');
    }
    if (p === "/account/authenticator" && ["GET", "POST"].includes(method)) {
      if (!authenticator || !session || session.state !== "active")
        return page("Sign in first", "<p>Sign in to your Onesa account to use your authenticator.</p>" + nextStep("/login?return=%2Faccount%23account-security", "Sign in"), 403);
      const token = readCookie(req, "authenticator");
      const now = Date.now();
      const view = authenticator.view(token, sessionHash, session.id, now);
      if (!view) return page("Code check expired", "<p>For your security, this step only lasts five minutes. Start it again from your account.</p>" + nextStep("/account#account-security", "Back to your account"), 400);
      if (view.locked) return page(view.locked === "account" ? "Wait before trying again" : "Start this check again",
        "<p>Too many wrong codes were entered. " + (view.locked === "account" ? "For your security, wait ten minutes, then try again."
          : "Go back to your account and start again.") + "</p>" +
        nextStep("/account#account-security", "Back to your account") + (view.setupKey ? "" : lostAuthenticator()), 429);
      let feedback = "";
      if (method === "POST") {
        const input = new URLSearchParams(await req.text());
        if (req.headers.get("origin") !== env.origin || !compare(input.get("csrf"), session.csrf))
          return page("Code check expired", "<p>This page was open too long. Start the code check again from your account.</p>" + nextStep("/account#account-security", "Back to your account"), 403);
        const submitted = input.get("code") ?? "";
        const result = authenticator.verify(token, sessionHash, session.id, submitted, now);
        if (result.status === "verified") return redirect(result.destination, [
          cookie("session", result.session, 1800), cookie("authenticator", "", 0),
        ]);
        feedback = codeFeedback(submitted);
      }
      return page(view.replacing ? "Set up your new authenticator" : view.setupKey ? "Set up your authenticator" : "Enter your authenticator code",
        (view.setupKey ? "" : '<p>Open your authenticator app and enter the 6-digit code it shows for Onesa.</p>') +
        signedInAs(session.email) +
        authenticatorSetup(session.email, view.setupKey) + feedback +
        '<div class="authenticator-verification">' + post("/account/authenticator", session.csrf,
          '<label>6-digit code<input name="code" required inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6"></label>' +
          '<button class="primary">Verify and continue</button>') + '</div>' +
        (view.setupKey ? "" : backupEntry("/account/authenticator", session.csrf, "Verify backup code") + lostAuthenticator()), feedback ? 400 : 200);
    }
    if (p === replaceAuthenticatorPath && ["GET", "POST"].includes(method)) {
      if (!authenticator || !session || session.state !== "active")
        return session ? page("Not available", "<p>Sign in to your Onesa account first.</p>" +
          nextStep("/account#account-security", "Back to your account"), 403)
          : method === "POST" ? sessionEnded("/account#account-security")
          : redirect("/login?return=" + encodeURIComponent("/account#account-security"));
      if (!authenticator.enrolled(session.id)) return redirect("/verify-factor?return=%2Faccount%23account-security");
      const now = Date.now();
      if (!freshFactor(session.mfa_at, now))
        return page("Confirm it’s you", "<p>Enter a code from your current authenticator app, or a backup code, before you replace it.</p>" +
          nextStep("/verify-factor?return=" + encodeURIComponent(replaceAuthenticatorPath), "Enter a code") + lostAuthenticator(), 403);
      if (method === "GET")
        return page("Replace your authenticator",
          "<p>Set up Onesa in a new authenticator app, for example on a new phone. Your current app keeps working until you confirm a code from the new one.</p>" +
          post(replaceAuthenticatorPath, session.csrf, '<button class="primary">Set up a new authenticator</button>') +
          backLink("/account#account-security", "Back to your account"));
      const input = new URLSearchParams(await req.text());
      if (req.headers.get("origin") !== env.origin || !compare(input.get("csrf"), session.csrf))
        return page("Reload your account", "<p>This page was open too long. Start again from your account.</p>" +
          nextStep("/account#account-security", "Back to your account"), 403);
      const attempt = authenticator.startReplacement(sessionHash, session.id, "/account#account-security", now);
      return redirect("/account/authenticator", [cookie("authenticator", attempt, 300)]);
    }
    if (p === backupCodesPath && ["GET", "POST"].includes(method)) {
      if (!authenticator || !session || session.state !== "active")
        return session ? page("Backup codes aren’t available", "<p>Backup codes are for people with an authenticator app.</p>" +
          nextStep("/account#account-security", "Back to your account"), 403)
          : method === "POST" ? sessionEnded("/account#account-security")
          : redirect("/login?return=" + encodeURIComponent("/account#account-security"));
      if (!authenticator.enrolled(session.id))
        return page("Set up your authenticator first", "<p>Backup codes stand in for your authenticator app, so add the app first.</p>" +
          nextStep("/verify-factor?return=%2Faccount%23account-security", "Set up an authenticator app"), 409);
      const now = Date.now();
      if (!freshFactor(session.mfa_at, now))
        return page("Confirm it’s you", "<p>Enter a code from your authenticator app before creating backup codes.</p>" +
          nextStep("/verify-factor?return=" + encodeURIComponent(backupCodesPath), "Enter an authenticator code"), 403);
      if (method === "GET") {
        const left = authenticator.backupCodesLeft(session.id);
        return page("Backup codes",
          "<p>Backup codes let you sign in when you don’t have your phone. Each one works once, in place of a 6-digit code.</p>" +
          (left ? '<p class="muted">You have ' + left + " unused " + (left === 1 ? "code" : "codes") +
            ". New codes replace them, so the old ones stop working.</p>" : "") +
          post(backupCodesPath, session.csrf, '<button class="primary">' + (left ? "Create new backup codes" : "Create backup codes") + "</button>") +
          backLink("/account#account-security", "Back to your account"));
      }
      const input = new URLSearchParams(await req.text());
      if (req.headers.get("origin") !== env.origin || !compare(input.get("csrf"), session.csrf))
        return page("Reload your account", "<p>This page was open too long. Open backup codes again from your account.</p>" +
          nextStep("/account#account-security", "Back to your account"), 403);
      const codes = authenticator.createBackupCodes(session.id, now);
      return page("Save your backup codes",
        "<p>Save these " + backupCodeCount + " codes somewhere safe, such as a password manager or on paper. " +
        "This is the only time they’re shown.</p>" +
        '<ol class="backup-codes">' + codes.map(code => "<li><code>" + esc(code) + "</code></li>").join("") + "</ol>" +
        '<p class="muted">Each code works once. Any backup codes you had before no longer work.</p>' +
        nextStep("/account#account-security", "I’ve saved them"));
    }
    if (p === "/account/closure" && method === "GET")
      return redirect(session ? deletionPath : "/delete-account");
    // Public, so app stores and people who can't sign in can read how
    // deletion works before (or instead of) signing in.
    if (p === "/delete-account" && method === "GET") {
      // ?product=pasofi (for example) shows the page in that app's look.
      useBrand(url.searchParams.get("product"));
      return page("Delete your Onesa account",
        '<p>One Onesa account signs you in to PasoFi, Onesa Mobile, Onesa Farmer and every other app by Onesa UG. ' +
        "Deleting it ends your access to all of them.</p>" +
        '<h2>How to delete it</h2><ol class="steps">' +
        "<li>Sign in to your Onesa account.</li>" +
        "<li>Confirm it’s you: enter your password again, or a code from your authenticator app if you use one.</li>" +
        "<li>Check the apps that will lose access, then choose <strong>Delete my account</strong>.</li></ol>" +
        "<h2>What is deleted</h2><ul>" +
        "<li>Your sign-in, email address and password</li>" +
        "<li>Your access to every Onesa app</li>" +
        "<li>Your profile and data in each app, unless the law requires us to keep it</li></ul>" +
        '<h2 id="what-we-keep">What we keep, and for how long</h2><ul>' + retainedRecords() + "</ul>" +
        "<p>We finish within 30 days of your request" + (mailer ? ", and email you when we start and when we’re done" : "") + ".</p>" +
        "<p>Can’t sign in? " + deletionContact() + ", and we’ll delete it for you.</p>" +
        nextStep(session ? deletionPath : "/login?return=" + encodeURIComponent(deletionPath),
          session ? "Continue to delete your account" : "Sign in to delete your account"));
    }
    if (p === deletionPath && method === "GET") {
      if (!session) return redirect("/login?return=" + encodeURIComponent(deletionPath));
      if (store.activeGrant(session.id, "identity")?.role === "administrator")
        return page("Hand over administration first",
          "<p>You’re an Onesa account administrator. Ask another administrator to take over before you delete your account.</p>" +
          nextStep("/account", "Back to your account"), 409);
      if (!deletionVerified(session)) {
        const enrolled = authenticator?.enrolled(session.id);
        return page("Confirm it’s you",
          signedInAs(session.email) +
          (enrolled
            ? "<p>Before you delete your account, enter a code from your authenticator app.</p>" +
              nextStep("/verify-factor?return=" + encodeURIComponent(deletionPath), "Enter an authenticator code") + lostAuthenticator()
            : "<p>Before you delete your account, enter your password again.</p>" +
              nextStep("/confirm-sign-in?return=" + encodeURIComponent(deletionPath), "Enter your password")) +
          backLink("/account", "Keep my account"));
      }
      const affected = currentAccess(session);
      return page("Delete your account",
        signedInAs(session.email) +
        (affected.length
          ? "<p>You’ll lose access to:</p><ul>" + affected.map(name => "<li>" + esc(name) + "</li>").join("") + "</ul>"
          : "<p>You don’t use any Onesa apps with this account yet.</p>") +
        "<p>You’re signed out straight away. We finish deleting your data within 30 days. " +
        "This can’t be undone: you can create a new account later, but your history won’t come back.</p>" +
        post(deletionPath, session.csrf,
          '<label class="confirm" style="display:flex;align-items:flex-start;gap:.65rem;margin:0 0 1rem">' +
          '<input type="checkbox" name="confirm" value="DELETE" required style="flex:none;width:1.4rem;height:1.4rem;min-height:0;margin:.15rem 0 0;padding:0">' +
          "<span>I understand that my Onesa account and my access to these apps will be deleted</span></label>" +
          '<div class="actions"><button class="primary" style="background:#A3242F;border-color:#A3242F;color:#fff">Delete my account</button>' +
          '<a href="/account">Keep my account</a></div>'));
    }
    if (["/admin/change", "/admin/invite"].includes(p) && method === "GET") return redirect("/admin");
    if (p === "/" || p === "/account" || p === "/admin") {
      if (method !== "GET") return methodNotAllowed("GET, HEAD");
      if (!session) {
        if (p === "/admin") {
          const product = url.searchParams.get("product");
          // The search form lands here; see sessionEnded.
          if (url.searchParams.has("q")) return sessionEnded("/admin");
          return redirect("/login?return=" + encodeURIComponent(
            "/admin" + (product ? "?product=" + encodeURIComponent(product) : ""),
          ));
        }
        const invite = url.searchParams.get("invite");
        const suffix = invite && /^[\w-]{43}$/.test(invite) ? "?invite=" + encodeURIComponent(invite) : "";
        const signedOut = readCookie(req, "signed-out") === "1";
        const landing = page(
          "One account, all of Onesa",
          (signedOut ? '<p class="notice" role="status">You’re signed out of your Onesa account on this device.</p>' : "") +
          '<p>One Onesa account signs you in to every Onesa product.</p>' +
          '<ul class="feature-cards">' + [["products", "See every product you use"], ["access", "Ask for access to more"],
            ["security", "Keep your sign-in safe"], ["password", "Reset your password"]]
            .map(([name, line]) => "<li>" + tileIcon(name) + esc(line) + "</li>").join("") + "</ul>" +
          '<div class="actions"><a class="primary" href="/login' + suffix + '">Sign in</a>' +
          '<a href="/register' + suffix + '">Create an account</a></div>' +
          '<p class="muted hint"><a class="text-action" href="/delete-account">How to delete your account</a></p>',
        );
        if (signedOut) landing.headers.append("set-cookie", cookie("signed-out", "", 0));
        return landing;
      }
      if (p !== "/admin") {
        const products = productPanels(session);
        const active = session.state === "active";
        const enrolled = authenticator?.enrolled(session.id);
        const backupLeft = enrolled ? authenticator.backupCodesLeft(session.id) : 0;
        const factorLink = "/verify-factor?return=%2Faccount%23account-security";
        const listedAt = Date.now();
        const trusted = enrolled ? authenticator.trustedBrowsers(session.id, listedAt) : [];
        const here = new Set(trustedBrowserTokens(readCookie(req, "trusted-browser")).map(token => digest(token)));
        const trustedItem = enrolled ? '<div class="security-item" id="trusted-browsers"><h3>Trusted browsers</h3>' + (trusted.length
          ? '<p class="muted">These browsers don’t ask for a code when you sign in to staff and administrator tools.</p>' +
            '<ul class="trusted-browsers">' + trusted.map(row => "<li><div><strong>" + esc(row.label) + "</strong>" +
              (here.has(row.token_hash) ? " (this browser)" : "") + '<br><span class="muted">Trusted ' +
              esc(longDate.format(row.created_at)) + (row.last_used_at ? " · last used " + esc(longDate.format(row.last_used_at)) : "") +
              " · until " + esc(longDate.format(row.expires)) + "</span></div>" +
              post(trustedBrowsersPath, session.csrf, hidden("browser", row.ref) +
                '<button aria-label="Remove ' + esc(row.label) + '">Remove</button>') + "</li>").join("") + "</ul>"
          : '<p class="muted">None. When you enter a code to sign in, you can tick “Trust this browser” so that browser doesn’t ask again for 30 days.</p>') +
          "</div>" : "";
        return page(
          "Your Onesa, all in one place",
          '<div class="account-summary"><div class="actions"><strong>' + emailText(session.email) + "</strong>" +
            pill(session.state, active ? "Account active" : "Account pending") +
            '</div><p class="muted">Email verified</p>' +
            (active ? "" : '<p class="muted">An Onesa administrator still needs to approve your account. You can use products once it’s approved.</p>') + '</div>' +
            '<div class="account-grid">' + products +
            '<section class="account-panel panel-security" aria-labelledby="account-security"><div class="panel-head">' + tileIcon("security") + '<h2 id="account-security">Account security</h2></div>' +
            (authenticator
              ? '<div class="security-item"><h3>Authenticator app</h3>' + (enrolled
                ? "<p>" + pill("active", "On") + '</p><p class="muted">You enter a code from it when you sign in to staff and administrator tools.</p>' +
                  '<p><a class="text-action" href="' + factorLink + '">Test your authenticator</a></p>' +
                  '<p><a class="text-action" href="' + replaceAuthenticatorPath + '">Replace your authenticator</a></p></div>' +
                  '<div class="security-item"><h3>Backup codes</h3>' + (backupLeft
                    ? '<p class="muted">' + backupLeft + " unused. Each one signs you in once if you don’t have your phone.</p>"
                    : '<p class="muted">Create backup codes so you can still sign in if you lose your phone.</p>') +
                  '<p><a class="text-action" href="' + backupCodesPath + '">' + (backupLeft ? "Create new backup codes" : "Create backup codes") + "</a></p>" +
                  "</div>" + trustedItem
                : "<p>" + pill("none", "Not set up") + '</p><p class="muted">Staff and administrators need one to sign in.</p>' +
                  '<p><a class="text-action" href="' + factorLink + '">Set up an authenticator app</a></p></div>')
              : '<p><a class="text-action" href="' + factorLink + '">Set up or verify a second factor</a></p>') +
            '<div class="security-item"><h3>Password</h3>' + (env.connection
              ? '<p class="muted">We’ll email you a link to choose a new password.</p>' + post(
                  "/account/recovery",
                  session.csrf,
                  "<button>Email me a reset link</button>",
                )
              : '<p class="muted">Use “Forgot password” on the sign-in screen to choose a new password.</p>') + "</div>" +
            '<div class="security-item"><h3>Sign out everywhere</h3>' +
            '<p class="muted">Signs you out of your Onesa account on every browser and removes every trusted browser, ' +
            "so your next staff sign-in asks for a code. Apps already open stay signed in until their own session ends.</p>" +
            post(signOutEverywherePath, session.csrf, "<button>Sign out everywhere</button>") + "</div>" +
            '</section><section class="account-panel panel-closure" aria-labelledby="account-closure"><div class="panel-head">' + tileIcon("leave") + '<h2 id="account-closure">Delete your account</h2></div>' +
            '<p class="muted">This ends your access to every Onesa app. You confirm it’s you first, and we finish within 30 days.</p>' +
            '<p><a class="text-action" href="' + deletionPath + '">Delete your account</a></p>' +
            "</section></div>",
          200, true,
        );
      }
    }
    let form;
    if (method === "POST") {
      const section = p === "/account/enrollment" || p === "/account/access" ? "#product-access" :
        p === "/account/delete" ? "#account-closure" : "#account-security";
      const back = "/account" + section;
      // A sign-out from a page whose Account session already ended still
      // clears this browser and, when enabled, the provider session. It
      // changes no account data, so the same-origin check is enough.
      const sameOrigin = req.headers.get("origin") === env.origin;
      const adminAction = p === "/admin/change" || p === "/admin/invite";
      const accountAction = p.startsWith("/account/") || p === "/logout";
      if (p === "/logout" && !session && sameOrigin) return signOut(req, sessionHash);
      form = new URLSearchParams(await req.text());
      // Where an administrator returns to: the list the change came from.
      const scope = form.get("product"), subject = form.get("id");
      const adminBack = Object.hasOwn(products, scope ?? "") ? "/admin?product=" + encodeURIComponent(scope)
        : subject && form.get("kind")?.startsWith("deletion-") ? "/admin#deletion-requests"
        : subject ? "/admin?id=" + encodeURIComponent(subject) : "/admin";
      if (adminAction && signedInPage.getStore()) signedInPage.getStore().back = adminBack;
      if (!session && (accountAction && p !== "/logout" || adminAction)) return sessionEnded(adminAction ? adminBack : back);
      if (!session || !sameOrigin || !compare(form.get("csrf"), session.csrf))
        return page(adminAction ? "Reload administration" : "Reload your account",
          "<p>This page was open too long, so nothing was changed. Open it again and try once more.</p>" +
          (adminAction ? nextStep(adminBack, "Back to administration") : nextStep(back, "Return to your account")), 403);
      if (p === "/account/enrollment") {
        const product = form.get("product");
        const requested = requestedProducts(product);
        if (form.getAll("product").length > 1 || form.getAll("tier").length !== 1 ||
            (product !== null && (!requested.length || form.get("tier") !== "admin")))
          return page("Choose a product", "<p>Pick the product you want administrator access to.</p>" + nextStep("/account#product-access", "Back to your account"), 400);
        store.requestRegistration(session.id, form.get("tier"), ...requested);
        return redirect(product ? "/account#access-" + product : "/account");
      }
      if (p === "/account/access") {
        const product = form.get("product");
        const requested = requestedProducts(product);
        if (form.getAll("product").length !== 1 || !requested.length)
          return page("Choose a product", "<p>Pick one of the listed products to ask for access.</p>" + nextStep("/account#product-access", "Back to your account"), 400);
        store.requestAccess(session.id, ...requested);
        return redirect("/account");
      }
      if (p === deletionPath) {
        if (form.getAll("confirm").length !== 1 || form.get("confirm") !== "DELETE")
          return page("Tick the box to confirm", "<p>To delete your account, tick the box that confirms you understand what happens.</p>" +
            nextStep(deletionPath, "Back to account deletion"), 400);
        if (!deletionVerified(session))
          return page("Confirm it’s you first", "<p>It’s been more than 5 minutes since you confirmed it’s you. Confirm again, then delete your account.</p>" +
            nextStep(deletionPath, "Confirm it’s you"), 403);
        const method = freshFactor(session.mfa_at, Date.now()) ? "authenticator" : "password";
        const request = store.requestDeletion(session.id, method);
        if (mailer && !request.repeated)
          mailer.queue({ account: session.id, kind: "deletion-requested", to: session.email,
            ...deletionEmail(env.origin, "requested", session.email, request.reference, request.requestedAt) });
        // The session has ended, so this page no longer offers Sign out.
        if (signedInPage.getStore()) signedInPage.getStore().csrf = null;
        const result = page("We’re deleting your account",
          "<p>Request received on " + esc(longDate.format(request.requestedAt)) + ". Reference <strong>" + esc(request.reference) + "</strong>.</p>" +
          "<p>You’re signed out and can no longer use Onesa apps with this account.</p>" +
          "<p>We finish deleting your data by <strong>" + esc(longDate.format(request.requestedAt + deletionWindow)) + "</strong>. " +
          'Some records stay for a limited time because the law requires it: <a href="/delete-account#what-we-keep">see what we keep</a>.</p>' +
          (mailer ? "<p>We’re emailing a confirmation to <strong>" + emailText(session.email) + "</strong>.</p>" : "") +
          "<p>Changed your mind or have a question? " + deletionContact() + " and quote your reference.</p>");
        result.headers.append("set-cookie", cookie("session", "", 0));
        result.headers.append("set-cookie", cookie("registration", "", 0));
        return result;
      }
      if (p === "/account/recovery" && env.connection) {
        const recoveryNow = Date.now();
        const claimed = store.run(
          "INSERT INTO recovery_limit VALUES(?,?) ON CONFLICT(id) DO UPDATE SET next=excluded.next WHERE recovery_limit.next<=?",
          session.id,
          recoveryNow + 60000,
          recoveryNow,
        ).changes;
        if (!claimed)
          return page("Email already sent",
            "<p>We sent you a password email less than a minute ago. Check your inbox and spam folder first.</p>" +
            nextStep("/account#account-security", "Back to your account"), 429);
        let delivered = false;
        try {
          const r = await fetch(
            new URL("/dbconnections/change_password", env.issuer),
            {
              method: "POST",
              redirect: "error",
              signal: AbortSignal.timeout(5000),
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                client_id: env.clientId,
                email: session.email,
                connection: env.connection,
              }),
            },
          );
          delivered = r.ok;
        } catch {
          // Provider timeout or network failure must not become a generic 400.
        }
        if (!delivered) {
          // A timeout has an ambiguous delivery outcome. Retain the rate
          // limit so repeated requests cannot flood the recipient's inbox.
          return page("Email not confirmed",
            "<p>We couldn’t confirm that the password email was sent. Check your inbox. If nothing arrives after a minute, try again.</p>" +
            nextStep("/account#account-security", "Back to your account") + '<p class="muted">' + supportLine() + "</p>", 503);
        }
        store.audit(session.id, "request-password-recovery", session.id);
        return page("Check your inbox",
          "<p>We sent a link to <strong>" + emailText(session.email) + "</strong>. Open it to choose a new password. No email after a few minutes? Check your spam folder.</p>" +
          nextStep("/account#account-security", "Back to your account"));
      }
      if (p === trustedBrowsersPath && authenticator) {
        if (form.getAll("browser").length !== 1) return redirect("/account#trusted-browsers");
        const removed = authenticator.removeTrustedBrowser(session.id, form.get("browser"));
        const kept = trustedBrowserTokens(readCookie(req, "trusted-browser")).filter(token => digest(token) !== removed);
        return redirect("/account#trusted-browsers",
          removed && kept.length !== trustedBrowserTokens(readCookie(req, "trusted-browser")).length ? [trustedBrowserCookie(kept)] : []);
      }
      if (p === signOutEverywherePath) {
        // Every Onesa account session of this person ends, every remembered
        // code, trusted browser and verified code step is forgotten, then this
        // browser signs out.
        store.atomic(() => {
          const sessions = store.run("DELETE FROM sessions WHERE id=?", session.id).changes;
          store.run("DELETE FROM staff_factor_sessions WHERE id=?", session.id);
          store.run("DELETE FROM pasofi_authenticator_flows WHERE id=? AND verified_at IS NOT NULL", session.id);
          const browsers = store.run("DELETE FROM trusted_browsers WHERE id=?", session.id).changes;
          store.audit(session.id, "signed-out-everywhere", session.id, { sessions, trustedBrowsers: browsers });
        });
        const response = signOut(req, session.hash);
        response.headers.append("set-cookie", trustedBrowserCookie([]));
        return response;
      }
      if (p === "/logout") return signOut(req, session.hash);
    }
    if (!["/admin", "/admin/change", "/admin/invite"].includes(p))
      return page("Page unavailable", "<p>This address is not part of your Onesa account.</p>" +
        nextStep("/account", "Open your account"), 404);
    const identityGrant = session && store.activeGrant(session.id, "identity");
    const scopeProduct = (method === "POST" ? form?.get("product") : url.searchParams.get("product")) || "";
    if (scopeProduct && !Object.hasOwn(products, scopeProduct))
      return page("Product not found", "<p>Onesa has no product with that name.</p>" + nextStep("/admin", "Open Identity administration"), 404);
    const scopedGrant = session && scopeProduct
      ? store.activeGrant(session.id, scopeProduct)
      : null;
    const platformAdministrator = session && store.activeGrant(session.id, platformGrant)?.role === "administrator";
    const globalAdministrator = identityGrant?.role === "administrator" || platformAdministrator;
    const canManageProduct = Boolean(
      scopedGrant && ["administrator", "owner"].includes(scopedGrant.role) ||
      session && scopeProduct && store.activeProductAdministrator(session.id, scopeProduct),
    );
    if (!session || (scopeProduct ? !(globalAdministrator || canManageProduct) : !globalAdministrator)) {
      const request = method === "GET" && requestedProducts(scopeProduct).length
        ? '<p class="next"><a class="primary" href="' + esc(accessPath(scopeProduct, "administrator")) + '">Request administrator access</a></p>'
        : nextStep("/account", "Open your Onesa account");
      return page(scopeProduct ? "Administrator access required" : "Identity administrator required",
        "<p>" + (scopeProduct ? "Your Onesa account isn’t an administrator of " + esc(adminProductName(scopeProduct)) + "."
          : "Identity administration is only for Onesa’s account administrators.") + "</p>" + request, 403);
    }
    if (!freshFactor(session.mfa_at, Date.now()))
      return factorVerification(
        "Verify your identity",
        "/step-up?return=" + encodeURIComponent(scopeProduct ? "/admin?product=" + scopeProduct : "/admin"),
        authenticator
          ? "Enter a code from your authenticator app. If this is your first verification, follow the setup instructions."
          : "To open administration, sign in again and complete the authenticator prompt. If this is your first verification, follow the setup instructions.",
      );
    if (p === "/admin" && method === "GET") {
      if (scopeProduct) {
        const administrators = store.all(
          "SELECT a.id,a.email,a.revision,a.status,CASE WHEN pa.status='active' THEN pa.status ELSE g.status END AS product_status,CASE WHEN pa.status='active' THEN 'Product administrator' ELSE 'Identity grant' END AS source FROM accounts a LEFT JOIN product_administrators pa ON pa.id=a.id AND pa.product=? AND pa.status='active' LEFT JOIN grants g ON g.id=a.id AND g.product=? AND g.role='administrator' AND g.status='active' WHERE a.status='active' AND (pa.id IS NOT NULL OR g.id IS NOT NULL) ORDER BY a.email",
          scopeProduct,
          scopeProduct,
        );
        const list = administrators.map((user) => {
          const action = session.id === user.id ? "<span>Another administrator must change this.</span>"
            : user.product_status === "active"
            ? post("/admin/change", session.csrf,
                hidden("kind", "product-administrator") + hidden("product", scopeProduct) +
                hidden("id", user.id) + hidden("revision", user.revision) +
                hidden("status", "revoked") + "<button>Remove administrator</button>")
            : "<span>Managed by Identity</span>";
          return '<li class="admin-row"><div class="admin-identity"><strong>' + emailText(user.email) +
            '</strong><span class="muted">' + esc(user.source) + "</span></div>" + action + "</li>";
        }).join("");
        const productName = adminProductName(scopeProduct);
        const requests = store.all(
          `SELECT a.id,a.email,a.revision FROM accounts a
            JOIN audit e ON e.seq=(
              SELECT seq FROM audit WHERE target=a.id AND action='product-administrator-request'
                AND json_extract(detail,'$.product')=? ORDER BY seq DESC LIMIT 1
            )
            WHERE a.status IN ('active','pending') AND json_extract(e.detail,'$.status')='pending'
            ORDER BY a.email`,
          scopeProduct,
        );
        const reviews = requests.map(user => '<li class="admin-row"><strong>' + emailText(user.email) + "</strong>" +
          (session.id === user.id ? '<span>Another administrator must review this request.</span>' :
            post("/admin/change", session.csrf, hidden("kind", "product-administrator-review") +
              hidden("product", scopeProduct) + hidden("id", user.id) + hidden("revision", user.revision) +
              '<div class="admin-actions"><button name="status" value="active">Approve administrator access</button>' +
              '<button name="status" value="rejected">Decline request</button>' + deleteRequestButton +
              '</div>')) + "</li>").join("");
        const staff = scopeProduct === "pasofi" ? store.all(`SELECT a.id,a.email,a.revision,
          json_extract(e.detail,'$.status') AS status FROM accounts a JOIN audit e ON e.seq=(
            SELECT seq FROM audit WHERE target=a.id AND action='product-staff-request' ORDER BY seq DESC LIMIT 1
          ) WHERE a.status IN ('active','pending') AND json_extract(e.detail,'$.status') IN ('pending','active','revoked')
          ORDER BY CASE status WHEN 'pending' THEN 0 WHEN 'active' THEN 1 ELSE 2 END,a.email`) : [];
        const staffReviews = staff.map(user => '<li class="admin-row"><div class="admin-identity"><strong>' +
          emailText(user.email) + '</strong>' + pill(user.status, accessLabels[user.status]) + '</div>' +
          (session.id === user.id ? '<span>Another administrator must review this request.</span>' :
            post("/admin/change", session.csrf, hidden("kind", "product-staff-review") +
              hidden("product", scopeProduct) + hidden("id", user.id) + hidden("revision", user.revision) +
              '<div class="admin-actions">' + (user.status === "active"
                ? '<button name="status" value="revoked">Remove staff access</button>'
                : user.status === "revoked" ? '<button name="status" value="active">Restore staff access</button>'
                : '<button name="status" value="active">Approve staff access</button>' +
                  '<button name="status" value="rejected">Decline request</button>' + deleteRequestButton) + '</div>')) + "</li>").join("");
        return page(
          productName + " administrators",
          '<div class="identity-admin">' +
            (globalAdministrator ? '<a class="text-action" href="/admin">Identity administration</a>' : "") +
            (reviews ? '<section><h2>Pending administrator requests</h2><ul class="admin-list">' + reviews + "</ul></section>" : "") +
            (scopeProduct === "pasofi" ? '<section><h2>Staff access</h2>' + (staffReviews
              ? '<ul class="admin-list">' + staffReviews + '</ul>' : '<p>No staff requests.</p>') + '</section>' : "") +
            '<section><h2>Current administrators</h2>' +
            (list ? '<ul class="admin-list">' + list + "</ul>" : "<p>No administrators assigned.</p>") + "</section>" +
            // Identity administrators hold the role itself, given per account.
            (scopeProduct === "identity" ? '<p class="muted">To add an Identity administrator, open their account under Identity administration and choose Manage product access.</p></div>'
            : '<details class="admin-panel admin-form"><summary>Add an administrator</summary><div class="admin-panel-body">' +
            post("/admin/change", session.csrf,
              hidden("kind", "product-administrator") + hidden("product", scopeProduct) + hidden("status", "active") +
              '<label>Verified account email<input type="email" name="email" required autocomplete="off"></label>' +
              '<button class="primary">Add administrator</button>') + "</div></details></div>"),
          200, true,
        );
      }
      const id = url.searchParams.get("id") || "";
      const search = (url.searchParams.get("q") || "").trim().slice(0, 254);
      // Accounts with something to review come first and are looked up on their
      // own, so the limit on the full list never hides a request.
      const matches = "(?='' OR id=lower(?) OR instr(lower(email),lower(?))>0)";
      const awaiting = `id IN (SELECT id FROM grants WHERE status='pending'
        UNION SELECT e.target FROM audit e WHERE json_extract(e.detail,'$.status')='pending' AND (
          (e.action='shared-registration' AND e.target<>? AND NOT EXISTS (SELECT 1 FROM audit n WHERE n.target=e.target AND n.seq>e.seq
            AND n.action='shared-registration' AND json_extract(n.detail,'$.tier') IS json_extract(e.detail,'$.tier'))) OR
          (e.action='product-administrator-request' AND NOT EXISTS (SELECT 1 FROM audit n WHERE n.target=e.target AND n.seq>e.seq
            AND n.action='product-administrator-request' AND json_extract(n.detail,'$.product') IS json_extract(e.detail,'$.product'))) OR
          (e.action='product-staff-request' AND NOT EXISTS (SELECT 1 FROM audit n WHERE n.target=e.target AND n.seq>e.seq
            AND n.action='product-staff-request'))))`;
      const listed = condition => store.all("SELECT * FROM accounts WHERE " + matches + " AND " + condition + " ORDER BY email LIMIT 201",
        search, search, search, session.id);
      const waiting = id ? [] : listed(awaiting);
      const others = id ? store.all("SELECT * FROM accounts WHERE id=?", id) : listed("NOT " + awaiting);
      const users = [...waiting.slice(0, 200), ...others.slice(0, 200)].sort((a, b) => a.email < b.email ? -1 : a.email > b.email ? 1 : 0);
      const openAccount = Boolean((id || search) && users.length === 1);
      const assignments = Object.entries(products).map(([product, roles]) => {
        const name = adminProductName(product);
        return '<optgroup label="' + esc(name) + '">' +
          roles.map(role => '<option value="' + esc(product + "/" + role) + '">' +
            esc(name + " · " + adminLabel(role)) + "</option>").join("") + "</optgroup>";
      }).join("");
      const pendingAccounts = [], otherAccounts = [];
      for (const user of users) {
        const base = hidden("id", user.id) + hidden("revision", user.revision);
        const grants = store.all("SELECT product,role,status FROM grants WHERE id=? ORDER BY product", user.id);
        const registrationsByTier = [...registrations(store.db, user.id)];
        const administratorRequests = [...productAdministratorRequests(store.db, user.id)]
          .filter(([, status]) => status === "pending");
        const staffPending = store.staffRequest(user.id) === "pending";
        const accessRequests = grants.filter(grant =>
          grant.status === "pending" && accountProducts.get(grant.product)?.role === grant.role);
        const reviewCount = accessRequests.length + administratorRequests.length + Number(staffPending) +
          (session.id === user.id ? 0 : registrationsByTier.filter(([, status]) => status === "pending").length);
        const registrationRows = registrationsByTier.map(([tier, status]) => {
          const title = tier === "admin" ? "Shared administrator registration" : "Shared user registration";
          const row = '<div class="admin-row"><div class="admin-identity"><strong>' + title + "</strong>" + pill(status, adminLabel(status)) + "</div>";
          if (session.id === user.id) return row + "</div>";
          const buttons = status === "active" ? '<button name="status" value="revoked">Remove access</button>'
            : '<button name="status" value="active">Approve registration</button>' +
              (status === "pending" ? '<button name="status" value="rejected">Decline</button>' + deleteRequestButton : "");
          return post("/admin/change", session.csrf, base + hidden("kind", "registration") + hidden("tier", tier) +
            row + '<div class="admin-actions">' + buttons + "</div></div>");
        }).join("");
        const requestRows = accessRequests.map(grant => post("/admin/change", session.csrf,
          base + hidden("kind", "review") + hidden("assignment", grant.product + "/" + grant.role) +
          '<div class="admin-row"><div class="admin-identity"><strong>' + esc(adminProductName(grant.product)) +
          '</strong><span class="muted">' + esc(adminLabel(grant.role)) + ' access request</span></div>' +
          '<div class="admin-actions"><button name="status" value="active">Approve</button>' +
          '<button name="status" value="rejected">Decline</button>' + deleteRequestButton + "</div></div>",
        )).join("") + administratorRequests.map(([product]) =>
          '<p class="admin-row"><a href="/admin?product=' + esc(product) + '">Review ' +
          esc(adminProductName(product)) + " administrator request</a></p>",
        ).join("") + (staffPending ? '<p class="admin-row"><a href="/admin?product=pasofi">Review PasoFi staff request</a></p>' : "");
        const grantRows = grants.map(grant =>
          '<li class="admin-row"><div class="admin-identity"><strong>' +
          esc(grant.product === platformGrant ? "Platform access" : adminProductName(grant.product)) +
          '</strong><span class="muted">' + esc(adminLabel(grant.role)) + "</span></div>" +
          pill(grant.status, adminLabel(grant.status)) + "</li>",
        ).join("");
        const managedRows = store.all("SELECT product FROM product_administrators WHERE id=? AND status='active' ORDER BY product", user.id)
          .map(({ product }) => '<li class="admin-row"><div class="admin-identity"><strong>' + esc(adminProductName(product)) +
            '</strong><span class="muted">Product administrator</span>' + pill("active", "Active") + "</div>" +
            (session.id === user.id || user.status !== "active" ? "" : post("/admin/change", session.csrf, base +
              hidden("kind", "product-administrator") + hidden("product", product) + hidden("status", "revoked") +
              "<button>Remove administrator</button>")) + "</li>").join("");
        const account = '<li><details class="admin-account"' + (openAccount ? " open" : "") + ">" +
          '<summary><strong>' + emailText(user.email) + '</strong><span class="admin-account-meta">' +
          pill(user.status, adminLabel(user.status)) +
          (reviewCount ? pill("pending", reviewCount + (reviewCount === 1 ? " pending request" : " pending requests")) : "") +
          '</span></summary><div class="admin-account-body">' +
          '<p class="muted">Onesa user ID <code>' + esc(user.id) + "</code></p>" +
          (registrationRows || requestRows ? '<section class="admin-detail"><h3>Requests and registration</h3>' + registrationRows + requestRows + "</section>" : "") +
          (grantRows || managedRows ? '<section><h3>Product access</h3><ul class="admin-list">' + managedRows + grantRows + "</ul></section>" : "") +
          (platformAdministrator && session.id !== user.id && user.status === "active" ?
            post("/admin/change", session.csrf, base + hidden("kind", "platform-administrator") +
              (grants.some(grant => grant.product === platformGrant && grant.status === "active")
                ? '<button name="status" value="revoked">Remove platform administrator</button>'
                : '<button name="status" value="active">Grant platform administrator</button>')) : "") +
          (authenticator?.enrolled(user.id) && session.id !== user.id
            ? '<details class="admin-panel admin-form"><summary>Reset authenticator</summary><div class="admin-panel-body">' +
              "<p>Only after you’ve confirmed who’s asking, for example by calling a number you already have for them. " +
              "They’re signed out now and set up a new authenticator at their next sign-in.</p>" +
              post("/admin/change", session.csrf, base + hidden("kind", "authenticator-reset") +
                "<button>Reset authenticator</button>") + "</div></details>"
            : "") +
          '<details class="admin-panel admin-form"><summary>Manage account status</summary><div class="admin-panel-body">' +
          post("/admin/change", session.csrf, base + hidden("kind", "status") +
            '<label>Account status<select name="status">' +
            options(["active", "suspended", "pending", "rejected"], user.status) +
            "</select></label><button>Update account</button>") + "</div></details>" +
          '<details class="admin-panel admin-form admin-access"><summary>Manage product access</summary><div class="admin-panel-body">' +
          post("/admin/change", session.csrf, base + hidden("kind", "grant") +
            '<label>Product and role<select name="assignment" required><option value="" disabled selected>Choose a product and role</option>' +
            assignments + '</select></label><label>Access<select name="status">' +
            options(["active", "revoked"]) + "</select></label><button>Update access</button>") +
          "</div></details></div></details></li>";
        (reviewCount ? pendingAccounts : otherAccounts).push(account);
      }
      const now = Date.now();
      const deletions = store.deletionQueue().map(request => {
        const due = request.requested_at + deletionWindow;
        const days = Math.ceil(Math.abs(due - now) / 86400000);
        const clock = due >= now
          ? pill("pending", days + (days === 1 ? " day left" : " days left"))
          : pill("rejected", "Overdue by " + days + (days === 1 ? " day" : " days"));
        const done = request.steps.every(step => step.status === "completed");
        const steps = request.steps.map(step => {
          const label = { pending: "To do", completed: "Done", failed: "Failed" }[step.status];
          const row = '<div class="admin-identity"><strong>' + esc(deletionStepName(step.target)) + "</strong>" +
            (step.receipt ? '<span class="muted">' + esc(step.receipt) + "</span>" : "") + "</div>" +
            pill(step.status === "completed" ? "active" : step.status === "failed" ? "rejected" : "pending", label);
          if (step.status === "completed") return '<li class="admin-row admin-step">' + row + "</li>";
          const auth0 = step.target !== "auth0" ? "" : env.verification
            ? post("/admin/change", session.csrf, hidden("kind", "deletion-auth0") + hidden("id", request.id) +
                "<button>Remove Auth0 sign-in</button>")
            : '<p class="muted">Delete ' + (store.all("SELECT subject FROM links WHERE id=? AND issuer=?", request.id, env.issuer)
                .map(link => "<code>" + esc(link.subject) + "</code>").join(", ") || "the person’s user") +
              " in the Auth0 dashboard (User Management → Users), then mark this step done.</p>";
          return '<li class="admin-row admin-step">' + row + '<div class="admin-step-actions">' + auth0 +
            '<details class="admin-panel admin-form"><summary>Record outcome</summary><div class="admin-panel-body">' +
            post("/admin/change", session.csrf, hidden("kind", "deletion-step") + hidden("id", request.id) +
              hidden("target", step.target) +
              '<label>Note (what was removed, or why it failed)<input name="receipt" maxlength="500" autocomplete="off"></label>' +
              '<div class="admin-actions"><button name="status" value="completed">Mark done</button>' +
              '<button name="status" value="failed">Mark failed</button></div>') + "</div></details></div></li>";
        }).join("");
        return '<li><details class="admin-account"><summary><strong>' + emailText(request.email) +
          '</strong><span class="admin-account-meta">' + pill("pending", request.reference) + clock + "</span></summary>" +
          '<div class="admin-account-body"><p class="muted">Requested ' + esc(longDate.format(request.requested_at)) +
          " · finish by " + esc(longDate.format(due)) + " · confirmed with " +
          (request.method === "password" ? "password" : "authenticator") + "</p>" +
          '<ul class="admin-list">' + steps + "</ul>" +
          (done
            ? post("/admin/change", session.csrf, hidden("kind", "deletion-finish") + hidden("id", request.id) +
                "<p>Every step is done. Finishing removes the email address, sign-in links and authenticator Onesa Identity holds" +
                (mailer ? ", after emailing the person that their account is deleted" : "") +
                ". The security log stays for 12 months after each entry.</p>" +
                '<button class="primary">Finish deletion</button>')
            : '<p class="muted">Mark each step done once that app (or Auth0) has deleted the person’s data, then finish the deletion.</p>') +
          "</div></details></li>";
      }).join("");
      const history = store.all("SELECT * FROM audit ORDER BY seq DESC LIMIT 100").map(event => {
        const date = new Date(event.at);
        const action = ["shared-registration", "product-administrator-request", "review"].includes(event.action) &&
          JSON.parse(event.detail).status === "deleted" ? "Request deleted" : adminLabel(event.action);
        return '<li><details><summary>' + esc(action) + ' · <time datetime="' +
          esc(date.toISOString()) + '">' + esc(auditDate.format(date)) + " UTC</time></summary>" +
          "<p>Actor <code>" + esc(event.actor) + "</code></p><p>Target <code>" + esc(event.target) +
          "</code></p><pre>" + esc(event.detail) + "</pre></details></li>";
      }).join("");
      return page(
        "Identity administration",
        '<div class="identity-admin"><div class="admin-toolbar">' +
          '<form class="admin-search" action="/admin"><label>Find by email or Onesa user ID<input type="search" name="q" maxlength="254" value="' +
          esc(id || search) + '"></label><button class="primary">Find</button></form>' +
          '<details class="admin-panel admin-form"><summary>Create invitation</summary><div class="admin-panel-body">' +
          post("/admin/invite", session.csrf,
            '<label>Invitation email<input type="email" required name="email"></label><button>Create invitation</button>') +
          "</div></details></div>" +
          (id || search ? '<a class="text-action" href="/admin">Show all accounts</a>' : "") +
          (deletions ? '<section id="deletion-requests"><h2>Deletion requests</h2><ul class="admin-list">' + deletions + "</ul></section>" : "") +
          (pendingAccounts.length ? '<section><h2>Pending requests</h2><ul class="admin-list">' + pendingAccounts.join("") + "</ul>" +
            (waiting.length > 200 ? '<p class="muted">Showing the first 200 accounts with requests. The rest appear as you work through these.</p>' : "") + "</section>" : "") +
          (otherAccounts.length ? "<section><h2>" + (pendingAccounts.length ? "Other accounts" : "Accounts") +
            '</h2><ul class="admin-list">' + otherAccounts.join("") + "</ul></section>" : "") +
          (!users.length ? '<p class="muted">No matching accounts.</p>' : "") +
          (others.length > 200 ? '<p class="muted">Showing the first 200 accounts. Use search to find a specific account.</p>' : "") +
          '<details class="admin-panel"><summary>Recent audit history</summary><div class="admin-panel-body admin-audit">' +
          (history ? '<ol class="admin-list">' + history + "</ol>" : '<p class="muted">No audit events recorded.</p>') +
          "</div></details></div>",
        200, true,
      );
    }
    if (p === "/admin/invite" && method === "POST") {
      const token = store.invite(session.id, form.get("email"));
      return page("Invitation created",
        "<p>Copy this link and send it to <strong>" + emailText(form.get("email").trim()) + "</strong>. It works once, for 24 hours, and won’t be shown again.</p>" +
        '<p><code class="setup-key">' + esc(env.origin + "/register?invite=" + token) + "</code></p>" +
        nextStep("/admin", "Back to administration"));
    }
    if (p === "/admin/change" && method === "POST") {
      const scope = scopeProduct;
      const kind = form.get("kind");
      if (["deletion-step", "deletion-auth0", "deletion-finish", "authenticator-reset"].includes(kind)) {
        if (scope || !globalAdministrator) return page("Identity administrator required",
          "<p>Identity administration is only for Onesa’s account administrators.</p>" + nextStep("/account", "Open your Onesa account"), 403);
        const target = form.get("id") || "";
        if (kind === "authenticator-reset") {
          store.resetAuthenticator(session.id, target, Number(form.get("revision")));
          return redirect("/admin?id=" + encodeURIComponent(target));
        }
        if (kind === "deletion-step")
          store.deletionStep(session.id, target, form.get("target"), form.get("status"), form.get("receipt"));
        if (kind === "deletion-finish") {
          const request = store.deletionQueue().find(entry => entry.id === target);
          store.finishDeletion(session.id, target);
          if (mailer && request?.email && !request.email.endsWith("@deleted.invalid"))
            mailer.queue({ account: target, kind: "deletion-completed", to: request.email,
              ...deletionEmail(env.origin, "completed", request.email, request.reference, request.requested_at) });
        }
        if (kind === "deletion-auth0") {
          const request = store.deletionQueue().find(entry => entry.id === target);
          if (!request || !env.verification) throw new Rejected("This deletion request is already finished or doesn’t exist");
          const subjects = store.all("SELECT subject FROM links WHERE id=? AND issuer=?", target, env.issuer)
            .map(link => link.subject);
          let removed = true;
          for (const subject of subjects)
            removed = removed && await deleteAuth0User(env.verification, subject).catch(() => false);
          if (!removed)
            return page("Auth0 didn’t remove the sign-in",
              "<p>Onesa Identity isn’t allowed to delete Auth0 users yet, or Auth0 didn’t answer. " +
              "Delete the user in the Auth0 dashboard (User Management → Users), then mark this step done.</p>" +
              nextStep("/admin#deletion-requests", "Back to deletion requests"), 502);
          store.deletionStep(session.id, target, "auth0", "completed",
            subjects.length ? "Auth0 user deleted by Onesa Identity" : "No Auth0 sign-in was linked");
        }
        return redirect("/admin#deletion-requests");
      }
      if (["product-administrator-review", "product-staff-review"].includes(kind) && scope) {
        store.change(session.id, form.get("id"), Number(form.get("revision")), {
          kind,
          product: scope,
          status: form.get("status"),
        }, scope);
        return redirect("/admin?product=" + encodeURIComponent(scope));
      }
      if (form.get("kind") === "product-administrator") {
        if (!scope) return page("Choose a product", "<p>Open a product’s administrator list first.</p>" + nextStep("/admin", "Back to administration"), 400);
        let targetId = form.get("id");
        let targetRevision = Number(form.get("revision"));
        if (form.get("status") === "active") {
          const email = String(form.get("email") || "").trim().toLowerCase();
          const target = store.one(
            "SELECT a.id,a.revision FROM accounts a JOIN links l ON l.id=a.id AND l.issuer=? WHERE a.email=? COLLATE NOCASE AND a.status='active' LIMIT 1",
            env.issuer,
            email,
          );
          if (!target)
            throw new Rejected("Register and verify this address first, then activate the account before granting administrator access.");
          targetId = target.id;
          targetRevision = target.revision;
        }
        store.change(session.id, targetId, targetRevision, {
          kind: "product-administrator",
          product: scope,
          status: form.get("status"),
        }, scope);
        return redirect("/admin?product=" + encodeURIComponent(scope));
      }
      const [product, role] = (form.get("assignment") || "").split("/");
      store.change(session.id, form.get("id"), Number(form.get("revision")), {
        kind: form.get("kind"),
        ...(form.get("kind") === "registration" ? { tier: form.get("tier") } : {}),
        product,
        role,
        status: form.get("status"),
      }, scope || null);
      return redirect(scope
        ? "/admin?product=" + encodeURIComponent(scope)
        : "/admin?id=" + encodeURIComponent(form.get("id")));
    }
    return methodNotAllowed(p === "/admin" ? "GET, HEAD" : "POST");
  }
  // HEAD answers like GET without a body. It never starts a sign-in or uses up
  // a one-time link: link checkers and uptime monitors send it.
  const headPaths = new Set(["/", "/account", "/admin", "/access", "/delete-account", "/health", "/readyz", companyLockupPath]);
  async function handleHead(req) {
    const { pathname, origin } = new URL(req.url);
    if (origin === env.origin && ["/login", "/register"].includes(pathname)) return new Response(null, { status: store.currentFile() ? 200 : 503 });
    if (!headPaths.has(pathname)) return handle(req);
    const answer = await handle(new Request(req.url, { headers: req.headers }));
    answer.headers.delete("set-cookie");
    return new Response(null, { status: answer.status, headers: answer.headers });
  }
  const handler = async (req) => signedInPage.run({ csrf: null }, () => withBrandScope(async () => {
    let response;
    try {
      response = await (req.method === "HEAD" ? handleHead(req) : handle(req));
    } catch (e) {
      if (e instanceof Rejected) {
        response = refusedPage(e.message);
      } else {
        const reference = failureReference();
        logSignInFailure(reference, "request_handler", e?.name || "Error");
        response = page("Something went wrong",
          "<p>This is a problem on our side, not yours. Wait a minute, then try again.</p>" + nextStep("/account", "Open your account") +
          '<p class="muted">If it happens again, contact us and mention reference <strong>' + reference + "</strong>. " + supportLine() + "</p>", 503);
      }
    }
    // no-transform keeps the edge from rewriting pages (for example by
    // injecting an analytics script, which this CSP would block anyway).
    response.headers.set("cache-control", "no-store, no-transform");
    response.headers.set("strict-transport-security", "max-age=63072000; includeSubDomains");
    const requestUrl = new URL(req.url);
    // The lockup image never changes under its path, so browsers may keep it.
    if (requestUrl.pathname === companyLockupPath && response.status === 200)
      response.headers.set("cache-control", "public, max-age=86400, no-transform");
    const staffVerification = requestUrl.pathname === pasoFiFactorPath;
    const accountVerification = requestUrl.pathname === "/account/authenticator";
    if (!response.headers.has("referrer-policy")) {
      const staffEntry = staffVerification && requestUrl.searchParams.has("ticket");
      response.headers.set("referrer-policy", staffEntry ? "no-referrer" : "same-origin");
    }
    response.headers.set("x-content-type-options", "nosniff");
    response.headers.set(
      "content-security-policy",
      "default-src 'none'; img-src " + onesaIcon +
      (accountVerification || staffVerification ? " data:" : "") + "; style-src 'unsafe-inline'; form-action 'self'" +
      (staffVerification ? " " + new URL(env.issuer).origin : "") + "; frame-ancestors 'none'; base-uri 'none'",
    );
    return response;
  }));
  handler.mailer = mailer;
  return handler;
}
