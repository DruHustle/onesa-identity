import assert from "node:assert/strict";
import test from "node:test";
import { probe } from "../scripts/portfolio-registration-smoke.mjs";

test("the public sign-in audit distinguishes product entry, catalog denial and provider redirects", async t => {
  const url = "https://security.onesa.eu/auth/login";
  const login = new URL("https://auth.onesa.eu/authorize");
  login.search = new URLSearchParams({
    redirect_uri: "https://security.onesa.eu/auth/callback", response_type: "code",
    code_challenge_method: "S256", state: "fixture-state", nonce: "fixture-nonce", code_challenge: "fixture-challenge",
  });
  let response;
  t.mock.method(globalThis, "fetch", async () => response);
  for (const [kind, fixture, expected] of [
    ["account", new Response('<a href="/login">Sign in</a><a href="/register">Create account</a>'), "REACHABLE"],
    ["account", new Response("Onesa Account"), "NO-GO"],
    ["docs-page", new Response('<a href="/sign-in">Sign in</a><a href="/register">Create an Onesa account</a>'), "REACHABLE"],
    ["docs-api", Response.json({ detail: "Sign in to Internal Documents" }, { status: 401 }), "REACHABLE"],
    ["docs-api", Response.json([]), "NO-GO"],
    ["docs-api", new Response("Sign in at the hosting provider", { status: 401 }), "NO-GO"],
    ["security-page", new Response('<a href="/auth/login">Continue with Onesa</a>'), "REACHABLE"],
    ["security-authorize", Response.redirect("https://hosting.example.test/sso", 302), "NO-GO"],
    ["security-authorize", Response.redirect(login.href, 307), "REACHABLE"],
  ]) {
    response = fixture;
    assert.equal((await probe(["fixture", "entry", kind, url])).result, expected, kind);
  }
});
