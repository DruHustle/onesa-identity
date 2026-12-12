// Applies the hosted sign-in look that works on Auth0's Free plan: the
// default theme (colours and the onesa [UG] logo), the prompt text that names
// the app ("Sign in to ${clientName}") and the application names it shows.
//
//   node auth0/branding/sync.js --check                # dry run: list what differs (exit 1 if anything does)
//   node auth0/branding/sync.js --apply <backup dir>   # save the current state there, apply, then verify
//
// It talks to the Management API with AUTH0_MANAGEMENT_TOKEN, or through a
// logged-in `auth0` CLI when that variable is not set.
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import theme from "./theme.json" with { type: "json" };
import copy from "./text.json" with { type: "json" };
import appNames from "./app-names.json" with { type: "json" };

const api = "https://onesa.eu.auth0.com/api/v2";
const defaultTheme = "/branding/themes/default";

function managedTheme(current) {
  // Each PATCH group may contain tenant-specific settings such as an existing font.
  return Object.fromEntries(Object.entries(theme).map(([group, fields]) => [
    group, { ...current?.[group], ...fields },
  ]));
}

function matchesTheme(current) {
  return !!current && Object.entries(theme).every(([group, fields]) =>
    Object.entries(fields).every(([key, value]) => {
      const actual = current[group]?.[key];
      if (group === "colors" || key === "background_color") {
        return typeof actual === "string" && actual.toLowerCase() === value.toLowerCase();
      }
      return isDeepStrictEqual(actual, value);
    }),
  );
}

// `save(name, value)` records each object before it is changed.
export async function syncBranding(request, apply = false, save = () => {}) {
  const pending = [];
  const current = await request(defaultTheme, "GET", undefined, true);
  if (!matchesTheme(current)) {
    pending.push("Universal Login theme");
    if (apply) {
      save("theme", current);
      if (current) {
        if (!current.themeId) throw new Error("Auth0 returned a default theme without an ID.");
        const { themeId, ...rest } = current;
        await request("/branding/themes/" + encodeURIComponent(themeId), "PATCH", { ...rest, ...managedTheme(current) });
      } else {
        await request("/branding/themes", "POST", theme);
      }
    }
  }
  // Prompt text PUT replaces all overrides for this language/prompt.
  // Preserve other screens and any labels that Onesa does not own.
  for (const [language, strings] of Object.entries(copy)) {
    for (const [screen, fields] of Object.entries(strings)) {
      const path = "/prompts/" + screen + "/custom-text/" + language;
      const prior = await request(path, "GET");
      const next = { ...prior, [screen]: { ...prior[screen], ...fields } };
      if (isDeepStrictEqual(prior, next)) continue;
      pending.push(language + " " + screen);
      if (apply) {
        save("custom-text-" + screen + "-" + language, prior);
        await request(path, "PUT", next);
      }
    }
  }
  for (const [client, name] of Object.entries(appNames.names)) {
    const path = "/clients/" + encodeURIComponent(client) + "?fields=client_id,name&include_fields=true";
    const prior = await request(path, "GET", undefined, true);
    if (!prior) {
      pending.push("missing application " + client);
      continue;
    }
    if (prior.name === name) continue;
    pending.push("application name " + JSON.stringify(prior.name) + " -> " + JSON.stringify(name));
    if (apply) {
      save("client-" + client, prior);
      await request("/clients/" + encodeURIComponent(client), "PATCH", { name });
    }
  }
  return pending;
}

function tokenRequest(token) {
  return async (path, method, body, allowMissing = false) => {
    const response = await fetch(api + path, {
      method, redirect: "error", signal: AbortSignal.timeout(15000),
      headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (allowMissing && response.status === 404) return null;
    if (!response.ok) throw new Error(method + " " + path + " returned HTTP " + response.status);
    if (method === "GET") return response.json();
    await response.body?.cancel();
  };
}

function cliRequest() {
  return async (path, method, body, allowMissing = false) => {
    const args = ["api", method.toLowerCase(), path.slice(1)];
    if (body !== undefined) args.push("--data", JSON.stringify(body));
    let output;
    try {
      output = execFileSync("auth0", args, { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", timeout: 30000 });
    } catch (error) {
      if (allowMissing && /404|not.?found/i.test(String(error.stderr) + String(error.stdout))) return null;
      throw new Error(method + " " + path + " failed: " + String(error.stderr || error.message).slice(0, 300));
    }
    if (method === "GET") return output.trim() ? JSON.parse(output) : {};
  };
}

if (import.meta.main) {
  const [mode, backup] = process.argv.slice(2);
  const token = process.env.AUTH0_MANAGEMENT_TOKEN;
  if (!["--check", "--apply"].includes(mode) || (mode === "--apply" && !backup)) {
    console.error("Use --check, or --apply <backup dir>. Set AUTH0_MANAGEMENT_TOKEN or log in with the auth0 CLI.");
    process.exitCode = 2;
  } else {
    const request = token ? tokenRequest(token) : cliRequest();
    const save = (name, value) => {
      mkdirSync(backup, { recursive: true, mode: 0o700 });
      writeFileSync(new URL(name + "-before.json", "file://" + backup.replace(/\/?$/, "/")),
        JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
    };
    try {
      if (mode === "--apply") await syncBranding(request, true, save);
      const pending = await syncBranding(request, false);
      console.log(pending.length ? "Pending: " + pending.join(", ") : "Verified the hosted sign-in theme, text and application names.");
      process.exitCode = pending.length ? 1 : 0;
    } catch (error) {
      console.error(error.message);
      process.exitCode = 1;
    }
  }
}
