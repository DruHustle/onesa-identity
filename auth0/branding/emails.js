// Builds the Auth0 account emails (verify email, reset password) so they wear
// the look of the app a person signed up in, like the hosted sign-in page
// (template.js). Auth0 renders the Liquid for each email and tells it which
// application started the flow (application.clientID); clients.json maps each
// product's own Auth0 client to that product. Shared clients and unknown
// applications keep the Onesa look, because an email cannot know which product
// a shared client was serving.
//
// Emails use a light body for every product so text and links stay readable in
// mail apps; dark products keep their header, accent and button colours.
//
//   node auth0/branding/emails.js           # print the generated templates (JSON)
//   node auth0/branding/emails.js --check   # exit 1 if auth0/branding/emails/ is stale
//   node auth0/branding/emails.js --write   # regenerate auth0/branding/emails/*.json
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { currentBrand, productBrand } from "../../src/brands.js";
import clients from "./clients.json" with { type: "json" };

export const emailsDirectory = new URL("./emails/", import.meta.url);
const clientId = /^[A-Za-z0-9_-]{16,128}$/;
const color = (value) => {
  if (!/^#[0-9A-Fa-f]{6}$/.test(String(value))) throw Error("Unsafe colour " + JSON.stringify(value));
  return String(value);
};
// Values are placed inside Liquid strings and HTML text, so they must not need escaping in either.
const text = (value) => {
  if (/[<>"'{}%\\&]/.test(String(value))) throw Error("Unsafe email text " + JSON.stringify(value));
  return String(value);
};
const font = (value) => {
  if (/[<>{}%\\;]/.test(String(value))) throw Error("Unsafe font " + JSON.stringify(value));
  return String(value).replaceAll('"', "'");
};

// Support lines shown in the footer. Products without one point to Onesa.
const support = new Map([
  ["pasofi", "Need help? WhatsApp or call PasoFi on +263 715 092 221."],
]);
const onesaSupport = "Sent by Onesa, onesa.eu.";

function luminance(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/** The email palette for a product (or the Onesa look for null). */
export function emailLook(product) {
  const onesa = currentBrand();
  const brand = product ? productBrand(product) : onesa;
  if (!brand) throw Error("Unknown product " + product);
  // Dark products use the Onesa light body; their own colours stay in the header and button.
  const body = luminance(brand.surface) > 0.5 ? brand : onesa;
  return {
    name: text(brand.name), font: font(brand.font),
    // The header lockup: "onesa" with the product's name small beside it, or a boxed "UG"
    // for Company Portal. Emails carry no images, so the product mark is left out.
    word: text(brand.lockup === "ug" ? "" : brand.word), wordInk: color(brand.wordInk ?? brand.headerInk),
    lockup: brand.lockup === "ug" ? "ug" : "product",
    bg: color(body.bg), surface: color(body.surface), ink: color(body.ink), heading: color(body.heading),
    muted: color(body.muted), line: color(body.line), link: color(body.link),
    headerBg: color(brand.headerBg === "transparent" ? brand.surface : brand.headerBg),
    headerInk: color(brand.headerInk), top: color(brand.top),
    accent: color(brand.accent), onAccent: color(brand.onAccent),
    radius: /^\d{1,3}px$/.test(brand.radius) ? brand.radius : "8px",
    support: text(support.get(product) ?? onesaSupport),
  };
}

const assignments = (look) => Object.entries(look).map(([key, value]) => `{%- assign e_${key} = "${value}" -%}`).join("");

/** Liquid that picks the product look from application.clientID. */
function chooser(config) {
  const used = new Set(), cases = [];
  for (const [id, client] of Object.entries(config.clients ?? {})) {
    if (!clientId.test(id)) throw Error("Invalid client ID " + JSON.stringify(id));
    if (client.product !== undefined && !productBrand(client.product)) throw Error("Unknown product " + client.product);
    if (!client.product || client.shared) continue;
    used.add(client.product);
    cases.push(`{%- when "${id}" -%}{%- assign e_product = "${client.product}" -%}`);
  }
  return [
    '{%- assign e_product = "" -%}',
    "{%- case application.clientID -%}", ...cases, "{%- endcase -%}",
    "{%- case e_product -%}",
    ...[...used].sort().map((product) => `{%- when "${product}" -%}${assignments(emailLook(product))}`),
    `{%- else -%}${assignments(emailLook(null))}`,
    "{%- endcase -%}",
  ].join("\n");
}

const messages = {
  verify_email: {
    lifetime: 432000,
    subject: "Confirm your email for {{ e_name }}",
    preheader: "One step left: confirm your email to finish creating your {{ e_name }} account.",
    heading: "Confirm your email",
    lead: "Thanks for signing up. Confirm <strong>{{ user.email | escape }}</strong> to finish creating your {{ e_name }} account.",
    button: "Confirm email",
    after: "The button works for 5 days. After confirming, return to {{ e_name }} and sign in.",
    ignore: "You are getting this email because this address was used to create a {{ e_name }} account. If that was not you, ignore this email and nothing will be set up.",
  },
  reset_email: {
    lifetime: 86400,
    subject: "Reset your {{ e_name }} password",
    preheader: "Choose a new password for your {{ e_name }} account.",
    heading: "Reset your password",
    lead: "We received a request to reset the password for <strong>{{ user.email | escape }}</strong>.",
    button: "Choose a new password",
    after: "The button works for 24 hours and can be used once. Your current password keeps working until you choose a new one.",
    ignore: "If you did not ask to reset your password, ignore this email. Your account stays as it is.",
  },
};

function body(config, message) {
  const p = "margin:0 0 16px;font-size:15px;line-height:1.55";
  return [
    "{%- comment -%}Generated by auth0/branding/emails.js from src/brands.js and clients.json. Do not edit by hand.{%- endcomment -%}",
    chooser(config),
    '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
    `<meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light"><title>${message.subject}</title></head>`,
    '<body style="margin:0;padding:0;background:{{ e_bg }};-webkit-text-size-adjust:100%">',
    `<div style="display:none;max-height:0;overflow:hidden;opacity:0">${message.preheader}</div>`,
    '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:{{ e_bg }}"><tr><td align="center" style="padding:32px 12px">',
    '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:520px;background:{{ e_surface }};border:1px solid {{ e_line }};border-radius:16px;overflow:hidden">',
    '<tr><td style="height:4px;line-height:4px;font-size:0;background:{{ e_top }}">&nbsp;</td></tr>',
    '<tr><td style="background:{{ e_headerBg }};padding:20px 28px;font-family:{{ e_font }};color:{{ e_headerInk }}">',
    '<div style="font-size:26px;font-weight:800;line-height:1.1;letter-spacing:-0.03em;white-space:nowrap">onesa',
    '{%- if e_lockup == "ug" -%}<span style="display:inline-block;box-sizing:border-box;width:14px;height:11px;overflow:hidden;margin-left:2px;border:1px solid {{ e_headerInk }};font-size:6px;font-weight:800;letter-spacing:0.02em;line-height:9px;text-align:center;vertical-align:baseline">UG</span>',
    '{%- else -%}<span style="margin-left:7px;font-size:11px;font-weight:400;letter-spacing:0.01em;color:{{ e_wordInk }}">{{ e_word }}</span>{%- endif -%}</div></td></tr>',
    '<tr><td style="padding:28px 28px 8px;font-family:{{ e_font }};color:{{ e_ink }}">',
    `<h1 style="margin:0 0 12px;font-size:22px;line-height:1.3;color:{{ e_heading }}">${message.heading}</h1>`,
    `<p style="${p}">${message.lead}</p>`,
    '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 20px"><tr>',
    '<td style="border-radius:{{ e_radius }};background:{{ e_accent }}">',
    `<a href="{{ url | escape }}" style="display:inline-block;padding:13px 26px;border-radius:{{ e_radius }};font-family:{{ e_font }};font-size:15px;font-weight:700;color:{{ e_onAccent }};text-decoration:none">${message.button}</a>`,
    "</td></tr></table>",
    `<p style="margin:0 0 16px;font-size:14px;line-height:1.55;color:{{ e_muted }}">${message.after}</p>`,
    '<p style="margin:0 0 20px;font-size:13px;line-height:1.55;color:{{ e_muted }}">Button not working? Copy this link into your browser:<br>',
    '<a href="{{ url | escape }}" style="color:{{ e_link }};word-break:break-all">{{ url | escape }}</a></p></td></tr>',
    '<tr><td style="padding:16px 28px 24px;border-top:1px solid {{ e_line }};font-family:{{ e_font }};font-size:12px;line-height:1.55;color:{{ e_muted }}">',
    `${message.ignore}<br><br>{{ e_support }}</td></tr>`,
    "</table></td></tr></table></body></html>",
    "",
  ].join("\n");
}

// Auth0 requires a sender when it creates a template (POST). This is the
// tenant's email provider default (Resend), the address Auth0's own emails used.
export const emailSender = "Onesa <notifications@onesa.eu>";

/** Management API bodies for PATCH /api/v2/email-templates/{template} (POST when the template is new). */
export function emailTemplates(config = clients) {
  return Object.entries(messages).map(([template, message]) => ({
    template,
    enabled: true,
    from: emailSender,
    syntax: "liquid",
    // The subject is rendered on its own; the application's name keeps it simple.
    subject: message.subject.replaceAll("{{ e_name }}", '{{ application.name | default: "Onesa" }}'),
    body: body(config, message),
    urlLifetimeInSeconds: message.lifetime,
  }));
}

if (import.meta.main) {
  const mode = process.argv[2];
  const next = emailTemplates().map((t) => [new URL(t.template + ".json", emailsDirectory), JSON.stringify(t, null, 2) + "\n"]);
  if (mode === "--write") {
    mkdirSync(emailsDirectory, { recursive: true });
    for (const [file, json] of next) writeFileSync(file, json);
  } else if (mode === "--check") {
    for (const [file, json] of next) {
      let current = "";
      try { current = readFileSync(file, "utf8"); } catch {}
      if (current !== json) { console.error(file.pathname + " is stale; run node auth0/branding/emails.js --write"); process.exitCode = 1; }
    }
  } else process.stdout.write(JSON.stringify(emailTemplates(), null, 2) + "\n");
}
