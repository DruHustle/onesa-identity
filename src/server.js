import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";
import { openStore, products, configurableAdminRoles, sharedProducts, audienceGroups } from "./store.js";
import { createApp } from "./web.js";
import { infrastructureEntry, productLaunchLinks, registrationReturns, returnKey } from "./registration-returns.js";

const hostname = url => url.hostname.replace(/\.$/, "");
// An app's private-use URI scheme: a reverse domain name, so it has a dot.
const appScheme = /^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+:$/;
const productionIdentityHosts = ["account.onesa.eu", "auth.onesa.eu", "onesa.eu.auth0.com"];

function productionRegistrationHosts() {
  const productionAccount = "https://account.onesa.eu";
  const productionHosts = new Set([...productionIdentityHosts, "portainer.onesa.eu"]);
  for (const target of registrationReturns(productionAccount).values()) {
    const url = new URL(target);
    if (url.protocol === "https:") productionHosts.add(hostname(url));
  }
  return productionHosts;
}

function stagingRegistrationReturns(issuer, account, override) {
  const productionHosts = productionRegistrationHosts();
  if (hostname(issuer) === hostname(account) ||
      [issuer, account].some(url => productionHosts.has(hostname(url))))
    throw Error("Staging requires separate nonproduction issuer and Account hosts");

  const returns = registrationReturns(account.origin, override);
  if (!returns.size) throw Error("Staging requires explicit product registration returns");
  const landing = returns.get(returnKey("portal", "web", "admin", infrastructureEntry));
  if (landing && [hostname(issuer), hostname(account)].includes(hostname(new URL(landing))))
    throw Error("Staging requires a separate Infrastructure registration landing");
  for (const target of returns.values()) {
    const url = new URL(target);
    if (url.protocol !== "https:" || productionHosts.has(hostname(url)))
      throw Error("Staging registration returns require nonproduction HTTPS hosts");
  }
  return returns;
}

export function configuration(env) {
  const required = (k) => {
    if (!env[k]) throw Error(k + " is required");
    return env[k];
  };
  function credential(key) {
    const path = env[key + "_FILE"];
    if (!path) return required(key);
    if (env[key]) throw Error("Set only one source for " + key);
    const value = readFileSync(path, "utf8").replace(/\r?\n$/, "");
    if (!value || /[\r\n\0]/.test(value)) throw Error("Invalid credential file for " + key);
    return value;
  }
  const storeMode = env.IDENTITY_STORE_MODE ?? "create";
  if (!["create", "existing"].includes(storeMode)) throw Error("Invalid IDENTITY_STORE_MODE");
  const isStaging = env.IDENTITY_ENVIRONMENT === "staging";
  if (isStaging && storeMode !== "existing") throw Error("Staging requires a commissioned store");
  const issuer = new URL(required("OIDC_ISSUER")),
    origin = new URL(required("IDENTITY_ORIGIN"));
  for (const u of [issuer, origin])
    if (
      u.protocol !== "https:" ||
      u.username ||
      u.password ||
      u.search ||
      u.hash ||
      u.pathname !== "/"
    )
      throw Error("Expected HTTPS origin");
  const returns = isStaging
    ? stagingRegistrationReturns(issuer, origin, env.REGISTRATION_RETURNS_JSON)
    : registrationReturns(origin.origin, env.REGISTRATION_RETURNS_JSON);
  const resources = new Map(),
    catalog = JSON.parse(required("RESOURCE_CLIENTS_JSON"));
  const clientId = required("OIDC_CLIENT_ID");
  const enrollmentReturns = new Set([origin.origin + "/callback"]);
  const productionHosts = isStaging ? productionRegistrationHosts() : new Set();
  for (const [audience, resource] of Object.entries(catalog)) {
    let endpoint;
    try {
      if (typeof audience !== "string" || !audience || audience.trim() !== audience)
        throw Error("Invalid audience");
      endpoint = new URL(audience);
    } catch {
      throw Error("Invalid resource registry");
    }
    if (
      endpoint.protocol !== "https:" ||
      endpoint.username ||
      endpoint.password ||
      endpoint.search ||
      endpoint.hash ||
      !resource ||
      typeof resource !== "object" ||
      Array.isArray(resource) ||
      !Object.hasOwn(products, resource.product) ||
      resource.product === "identity" ||
      (resource.platformAdmin !== undefined &&
        (typeof resource.platformAdmin !== "boolean" || !products[resource.product].includes("administrator"))) ||
      (resource.factorSession !== undefined && typeof resource.factorSession !== "boolean") ||
      (resource.sharedAdminRole !== undefined &&
        (!configurableAdminRoles.has(resource.product) ||
          !["admin", "administrator"].includes(resource.sharedAdminRole))) ||
      !Array.isArray(resource.clients) ||
      !resource.clients.length ||
      resource.clients.some(
        (c) =>
          typeof c !== "string" ||
          !c ||
          c.trim() !== c ||
          c.length > 256,
      ) ||
      new Set(resource.clients).size !== resource.clients.length
    )
      throw Error("Invalid resource registry");
    // First sign-in enrollment from an exact product callback. An app may use its
    // own private-use scheme (reverse domain name, RFC 8252), and a second client
    // of the same product may share a callback; two products never do.
    function enrollment(owner) {
      if (owner.enrollmentCallbacks === undefined) return;
      if (!sharedProducts.has(owner.product) || !Array.isArray(owner.enrollmentCallbacks) ||
          !owner.enrollmentCallbacks.length)
        throw Error("Invalid application enrollment registry");
      const own = new Map();
      for (const callback of owner.enrollmentCallbacks) {
        const destination = typeof callback?.redirectUri === "string" && URL.parse(callback.redirectUri);
        if (!destination || !(destination.protocol === "https:" || (!isStaging && appScheme.test(destination.protocol))) ||
            destination.href !== callback.redirectUri || !destination.hostname ||
            destination.username || destination.password || destination.search || destination.hash ||
            destination.hostname === origin.hostname || destination.hostname === issuer.hostname ||
            productionHosts.has(hostname(destination)) ||
            callback.client === clientId || !owner.clients.includes(callback.client) ||
            enrollmentReturns.has(destination.href) || own.get(destination.href)?.has(callback.client))
          throw Error("Invalid application enrollment registry");
        if (!own.has(destination.href)) own.set(destination.href, new Set());
        own.get(destination.href).add(callback.client);
      }
      for (const href of own.keys()) enrollmentReturns.add(href);
    }
    enrollment(resource);
    if (resource.members !== undefined) {
      // Products in one sharing group can use one API audience on the Auth0
      // Free plan. The exact callback Auth0 validated for a sign-in, or the
      // product a refresh names, selects a member; the entry's own product
      // answers every other request.
      const valid = callback => {
        const destination = typeof callback === "string" && URL.parse(callback);
        return destination && destination.protocol === "https:" && destination.href === callback &&
          !destination.username && !destination.password && !destination.search && !destination.hash;
      };
      const members = resource.members;
      const group = audienceGroups.find(products => products.has(resource.product));
      const seen = new Set([resource.product]), callbacks = new Set();
      if (!group || !Array.isArray(members) || !members.length)
        throw Error("Invalid shared audience registry");
      resource.members = members.map(member => {
        if (!member || typeof member !== "object" || Array.isArray(member) ||
            Object.keys(member).some(key => !["product", "clients", "callbacks", "enrollmentCallbacks", "factorSession"].includes(key)) ||
            (member.factorSession !== undefined && typeof member.factorSession !== "boolean") ||
            !group.has(member.product) || seen.has(member.product) ||
            !Array.isArray(member.clients) || !member.clients.length ||
            member.clients.some(c => typeof c !== "string" || !c || c.trim() !== c || c.length > 256) ||
            new Set(member.clients).size !== member.clients.length ||
            !Array.isArray(member.callbacks) || !member.callbacks.length ||
            member.callbacks.some(callback => !valid(callback) || callbacks.has(callback) ||
              new URL(callback).hostname === origin.hostname || new URL(callback).hostname === issuer.hostname) ||
            (member.enrollmentCallbacks !== undefined && (!Array.isArray(member.enrollmentCallbacks) ||
              member.enrollmentCallbacks.some(callback => !member.callbacks.includes(callback?.redirectUri)))))
          throw Error("Invalid shared audience registry");
        enrollment(member);
        seen.add(member.product);
        for (const callback of member.callbacks) callbacks.add(callback);
        return Object.freeze({
          product: member.product, clients: [...member.clients], callbacks: [...member.callbacks],
          ...(member.factorSession === true ? { factorSession: true } : {}),
          ...(member.enrollmentCallbacks ? { enrollmentCallbacks: member.enrollmentCallbacks.map(callback =>
            Object.freeze({ client: callback.client, redirectUri: callback.redirectUri })) } : {}),
        });
      });
      // An entry's own enrollment callback must keep selecting the entry.
      if (resource.enrollmentCallbacks?.some(callback => callbacks.has(callback.redirectUri)))
        throw Error("Invalid shared audience registry");
    }
    resources.set(audience, resource);
  }
  const policyKey = credential("ACTION_POLICY_KEY");
  if (policyKey.length < 32)
    throw Error("ACTION_POLICY_KEY must be high entropy");
  let verification;
  if (env.AUTH0_VERIFICATION_ORIGIN || env.AUTH0_VERIFICATION_CLIENT_ID ||
      env.AUTH0_VERIFICATION_CLIENT_SECRET || env.AUTH0_VERIFICATION_CLIENT_SECRET_FILE) {
    const management = new URL(required("AUTH0_VERIFICATION_ORIGIN"));
    const verificationClientId = required("AUTH0_VERIFICATION_CLIENT_ID");
    if (management.protocol !== "https:" || !management.hostname.endsWith(".auth0.com") ||
        management.pathname !== "/" || management.port || management.username ||
        management.password || management.search || management.hash ||
        verificationClientId === clientId)
      throw Error("Expected the Auth0 tenant origin and a separate email verification client");
    if (isStaging && productionIdentityHosts.includes(hostname(management)))
      throw Error("Staging requires a separate email verification tenant");
    verification = {
      origin: management.origin,
      clientId: verificationClientId,
      clientSecret: credential("AUTH0_VERIFICATION_CLIENT_SECRET"),
    };
  }
  // Email (deletion confirmations) stays off unless a Resend key is given.
  const mailProvider = env.IDENTITY_MAIL_PROVIDER ?? "disabled";
  if (!["disabled", "resend"].includes(mailProvider)) throw Error("Invalid IDENTITY_MAIL_PROVIDER");
  let mail;
  if (mailProvider === "resend") {
    const apiKey = credential("RESEND_API_KEY");
    if (!/^re_[A-Za-z0-9_]{8,200}$/.test(apiKey)) throw Error("Expected a Resend API key");
    const from = required("IDENTITY_MAIL_FROM");
    const address = /^[^<>\r\n"]{1,64} <([^@\s<>]+@[a-z0-9.-]+\.[a-z]{2,})>$/i;
    if (!address.test(from)) throw Error("IDENTITY_MAIL_FROM must look like: Onesa <account@mail.onesa.eu>");
    const replyTo = env.IDENTITY_MAIL_REPLY_TO;
    if (replyTo && !/^[^@\s<>]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(replyTo)) throw Error("Invalid IDENTITY_MAIL_REPLY_TO");
    mail = { apiKey, from, replyTo };
  }
  const authenticatorKey = env.IDENTITY_AUTHENTICATOR_KEY_FILE ? credential("IDENTITY_AUTHENTICATOR_KEY") : undefined;
  if (authenticatorKey && !/^[a-fA-F0-9]{64}$/.test(authenticatorKey))
    throw Error("Expected a 256-bit authenticator encryption key");
  return {
    issuer: issuer.href,
    origin: origin.origin,
    clientId,
    clientSecret: credential("OIDC_CLIENT_SECRET"),
    requireExistingStore: storeMode === "existing",
    resources,
    registrationReturns: returns,
    productLinks: productLaunchLinks(origin.origin),
    policyKey,
    connection: env.AUTH0_DATABASE_CONNECTION,
    auth0LogoutEnabled: env.AUTH0_LOGOUT_ENABLED === "true",
    verification,
    mail,
    authenticatorKey: authenticatorKey ? Buffer.from(authenticatorKey, "hex") : undefined,
  };
}

if (
  process.argv[1] &&
  pathToFileURL(process.argv[1]).href === import.meta.url
) {
  process.umask(0o077);
  const env = configuration(process.env);
  if (!process.env.IDENTITY_DATABASE)
    throw Error("IDENTITY_DATABASE is required");
  const store = openStore(process.env.IDENTITY_DATABASE, { existingOnly: env.requireExistingStore }),
    app = createApp(store, env);
  // Retention runs at start and every six hours; mail goes out every 20 s.
  const retain = () => { try { store.applyRetention(); } catch (error) { console.error("Retention failed:", error.message); } };
  retain();
  setInterval(retain, 6 * 3600000).unref();
  if (app.mailer) {
    const send = () => app.mailer.deliver().catch(error => console.error("Mail delivery failed:", error.message));
    setTimeout(send, 5000).unref();
    setInterval(send, 20000).unref();
  }
  createServer(async (incoming, out) => {
    try {
      const chunks = [];
      let bytes = 0;
      for await (const chunk of incoming) {
        bytes += chunk.length;
        if (bytes > 16384) {
          out.writeHead(413).end();
          return;
        }
        chunks.push(chunk);
      }
      const path = incoming.url || "/";
      if (!path.startsWith("/") || path.startsWith("//")) {
        out.writeHead(400).end();
        return;
      }
      const response = await app(
        new Request(env.origin + path, {
          method: incoming.method,
          headers: incoming.headers,
          ...(["GET", "HEAD"].includes(incoming.method)
            ? {}
            : { body: Buffer.concat(chunks) }),
        }),
      );
      const headers = Object.fromEntries(response.headers.entries());
      if (response.headers.has("set-cookie"))
        headers["set-cookie"] = response.headers.getSetCookie();
      out
        .writeHead(response.status, headers)
        .end(Buffer.from(await response.arrayBuffer()));
    } catch {
      out.writeHead(400).end();
    }
  }).listen(Number(process.env.PORT || 8080), "0.0.0.0");
}
