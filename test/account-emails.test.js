import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { emailLook, emailTemplates, emailsDirectory } from "../auth0/branding/emails.js";
import { loginTemplate } from "../auth0/branding/template.js";

const pasofiClient = "X5RLaFllkhATu8iAWBsNJTw2a7cSIk0u";
const sharedClient = "toAfd2aD67FIqdC87SkrXzt8zVkYRELH";

test("account emails cover email verification and password reset as Liquid templates", () => {
  const templates = emailTemplates();
  assert.deepEqual(templates.map((t) => t.template), ["verify_email", "reset_email"]);
  for (const t of templates) {
    assert.equal(t.syntax, "liquid");
    assert.equal(t.enabled, true);
    // POST /api/v2/email-templates rejects a template without a sender.
    assert.equal(t.from, "Onesa <notifications@onesa.eu>");
    assert.match(t.subject, /\{\{ application\.name \| default: "Onesa" \}\}/);
    // Everything a person or link can influence is escaped.
    assert.doesNotMatch(t.body, /\{\{ (url|user\.email) \}\}/);
    assert.match(t.body, /href="\{\{ url \| escape \}\}"/);
    assert.match(t.body, /\{\{ user\.email \| escape \}\}/);
    assert.doesNotMatch(t.body, /<script|<img|@import/i);
  }
  assert.equal(templates[0].urlLifetimeInSeconds, 432000);
  assert.equal(templates[1].urlLifetimeInSeconds, 86400);
});

test("a product's own client gets its look; shared clients keep the Onesa look", () => {
  const body = emailTemplates()[0].body;
  assert.match(body, new RegExp(`\\{%- when "${pasofiClient}" -%\\}\\{%- assign e_product = "pasofi" -%\\}`));
  assert.doesNotMatch(body, new RegExp(sharedClient));
  const pasofi = emailLook("pasofi");
  assert.equal(pasofi.name, "PasoFi");
  assert.equal(pasofi.headerBg, "#001A33");
  // The header shows the Onesa lockup: "onesa" with "pasofi" small in a soft blue.
  assert.equal(pasofi.word, "pasofi");
  assert.equal(pasofi.wordInk, "#73B0F8");
  assert.equal(pasofi.lockup, "product");
  assert.equal(emailLook("portal").lockup, "ug");
  assert.match(pasofi.support, /\+263 715 092 221/);
  // Dark products keep their header and button but use a light, readable body.
  const ai = emailLook("ai");
  assert.equal(ai.surface, "#FFFFFF");
  assert.equal(ai.accent, "#5EEAD4");
  assert.equal(emailLook(null).name, "Onesa");
});

test("generated email files are current", () => {
  for (const t of emailTemplates()) {
    const saved = readFileSync(new URL(t.template + ".json", emailsDirectory), "utf8");
    assert.equal(saved, JSON.stringify(t, null, 2) + "\n", t.template + ".json is stale; run node auth0/branding/emails.js --write");
  }
});

test("the PasoFi sign-in header shows its product line in the app's lime", () => {
  const template = loginTemplate();
  assert.match(template, /\.onesa-app-bar \.onesa-app-label\{color:#C7F5B5;opacity:1\}/);
  // Only PasoFi sets a label colour; the shared header rule stays as it was.
  assert.equal(template.match(/(?<!\.onesa-app-bar )\.onesa-app-label\{color:/g)?.length ?? 0, 0);
  assert.equal(template.match(/\.onesa-app-bar \.onesa-app-label\{color:/g).length, 1);
});
