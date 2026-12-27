// Install in a dedicated Onesa Auth0 tenant, including refresh-token exchanges.
// BEGIN DIRECT INFRASTRUCTURE ROLE
/**
 * Role-only assertion for the direct infrastructure callback. This application
 * uses the owner-approved email/password flow, without a second-factor gate.
 * This assertion is neither MFA proof nor permission to call a product API.
 * Missing client/callback settings leave existing application flows untouched.
 */
async function applyDirectInfrastructureRole(event, api, continuing) {
  const settings = event.secrets || {};
  const client = settings.INFRASTRUCTURE_DIRECT_CLIENT_ID;
  const callback = settings.INFRASTRUCTURE_DIRECT_CALLBACK;
  if (typeof client !== "string" || !client || typeof callback !== "string" || !callback ||
      event.client?.client_id !== client || event.transaction?.redirect_uri !== callback)
    return false;
  const deny = () => api.access.deny("Onesa access is unavailable for this application.");
  try {
    const redirect = new URL(callback);
    const audience = settings.INFRASTRUCTURE_DIRECT_AUDIENCE;
    const resource = new URL(audience);
    const userinfo = settings.INFRASTRUCTURE_DIRECT_USERINFO_RESOURCE;
    const profile = userinfo === undefined ? null : new URL(userinfo);
    const origin = new URL(settings.POLICY_ORIGIN);
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(client) ||
        redirect.protocol !== "https:" || redirect.username || redirect.password || redirect.port ||
        callback !== "https://it-infrastructure.onesa.eu/auth/callback" ||
        resource.protocol !== "https:" || audience !== resource.origin || resource.username || resource.password ||
        (profile && (profile.protocol !== "https:" || profile.username || profile.password ||
          profile.port || profile.search || profile.hash ||
          !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)?\.auth0\.com$/.test(profile.hostname) ||
          userinfo !== profile.origin + "/userinfo")) ||
        origin.protocol !== "https:" || origin.username || origin.password ||
        ![origin.origin, origin.origin + "/"].includes(settings.POLICY_ORIGIN) ||
        settings.POLICY_URL !== origin.origin + "/internal/decision" ||
        typeof settings.POLICY_KEY !== "string" || !settings.POLICY_KEY ||
        continuing || event.transaction?.protocol !== "oidc-basic-profile" ||
        event.connection?.strategy !== "auth0" || event.connection?.name !== "Username-Password-Authentication" ||
        event.user?.email_verified !== true || typeof event.user?.email !== "string" || event.user.email.length > 254 ||
        !/^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+\.[^\s@\x00-\x1f\x7f]+$/.test(event.user.email) ||
        typeof event.user?.user_id !== "string" || !/^auth0\|[A-Za-z0-9_-]{1,128}$/.test(event.user.user_id) ||
        (event.resource_server?.identifier && event.resource_server.identifier !== userinfo) ||
        Object.hasOwn(event.request?.query || {}, "audience") ||
        Object.hasOwn(event.request?.body || {}, "audience") ||
        typeof api.idToken?.setCustomClaim !== "function") {
      deny();
      return true;
    }
    const response = await fetch(settings.POLICY_URL, {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(3500),
      headers: { authorization: "Bearer " + settings.POLICY_KEY, "content-type": "application/json" },
      // No enrollment or browser-supplied audience. Identity resolves the live
      // grant for this exact provider subject, registered client and resource.
      body: JSON.stringify({ subject: event.user.user_id, audience, client, authenticationIntent: "infrastructure-admin" }),
    });
    if (!response.ok) {
      deny();
      return true;
    }
    const decision = await response.json();
    if (decision?.selfservice === true || typeof decision?.user_id !== "string" || !decision.user_id ||
        decision.product !== "portal" || decision.infrastructure_grant !== "assigned" || !Array.isArray(decision.roles) || decision.roles.length !== 1 ||
        !["administrator", "owner"].includes(decision.roles[0])) {
      deny();
      return true;
    }
    api.idToken.setCustomClaim("https://onesa.eu/claims/infrastructure_role", decision.roles[0]);
    api.idToken.setCustomClaim("https://onesa.eu/claims/infrastructure_grant", "assigned");
  } catch {
    deny();
  }
  // Do not run product issuance, emit infrastructure_admin, or assert MFA.
  return true;
}
// END DIRECT INFRASTRUCTURE ROLE
// BEGIN CLOUDFLARE INFRASTRUCTURE ROLE
/**
 * Role-only assertion for one Cloudflare Access callback. Access must enforce
 * its own independent MFA; this is neither MFA proof nor an API permission.
 * Missing client/callback settings leave existing application flows untouched.
 */
async function applyCloudflareInfrastructureRole(event, api, continuing) {
  const settings = event.secrets || {};
  const client = settings.CLOUDFLARE_INFRASTRUCTURE_CLIENT_ID;
  const callback = settings.CLOUDFLARE_INFRASTRUCTURE_CALLBACK;
  if (typeof client !== "string" || !client || typeof callback !== "string" || !callback ||
      event.client?.client_id !== client || event.transaction?.redirect_uri !== callback)
    return false;
  const deny = () => api.access.deny("Onesa access is unavailable for this application.");
  try {
    const redirect = new URL(callback);
    const audience = settings.CLOUDFLARE_INFRASTRUCTURE_AUDIENCE;
    const resource = new URL(audience);
    const userinfo = settings.CLOUDFLARE_INFRASTRUCTURE_USERINFO_RESOURCE;
    const profile = userinfo === undefined ? null : new URL(userinfo);
    const origin = new URL(settings.POLICY_ORIGIN);
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(client) ||
        redirect.protocol !== "https:" || redirect.username || redirect.password || redirect.port ||
        !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.cloudflareaccess\.com$/.test(redirect.hostname) ||
        callback !== redirect.origin + "/cdn-cgi/access/callback" ||
        resource.protocol !== "https:" || audience !== resource.origin || resource.username || resource.password ||
        (profile && (profile.protocol !== "https:" || profile.username || profile.password ||
          profile.port || profile.search || profile.hash ||
          !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)?\.auth0\.com$/.test(profile.hostname) ||
          userinfo !== profile.origin + "/userinfo")) ||
        origin.protocol !== "https:" || origin.username || origin.password ||
        ![origin.origin, origin.origin + "/"].includes(settings.POLICY_ORIGIN) ||
        settings.POLICY_URL !== origin.origin + "/internal/decision" ||
        typeof settings.POLICY_KEY !== "string" || !settings.POLICY_KEY ||
        continuing || event.transaction?.protocol !== "oidc-basic-profile" ||
        event.user?.email_verified !== true ||
        typeof event.user?.user_id !== "string" || !event.user.user_id || event.user.user_id.length > 512 ||
        (event.resource_server?.identifier && event.resource_server.identifier !== userinfo) ||
        Object.hasOwn(event.request?.query || {}, "audience") ||
        Object.hasOwn(event.request?.body || {}, "audience") ||
        typeof api.idToken?.setCustomClaim !== "function") {
      deny();
      return true;
    }
    const response = await fetch(settings.POLICY_URL, {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(3500),
      headers: { authorization: "Bearer " + settings.POLICY_KEY, "content-type": "application/json" },
      // No enrollment or browser-supplied audience. Identity resolves the live
      // grant for this exact provider subject, registered client and resource.
      body: JSON.stringify({ subject: event.user.user_id, audience, client }),
    });
    if (!response.ok) {
      deny();
      return true;
    }
    const decision = await response.json();
    if (decision?.selfservice === true || typeof decision?.user_id !== "string" || !decision.user_id ||
        decision.product !== "portal" || !Array.isArray(decision.roles) || decision.roles.length !== 1 ||
        !["administrator", "owner"].includes(decision.roles[0])) {
      deny();
      return true;
    }
    api.idToken.setCustomClaim("https://onesa.eu/claims/infrastructure_role", decision.roles[0]);
  } catch {
    deny();
  }
  // Do not run product issuance, emit infrastructure_admin, or assert MFA.
  return true;
}
// END CLOUDFLARE INFRASTRUCTURE ROLE
// BEGIN PASOFI CUSTOMER LOGIN
/**
 * PasoFi customers have their own email-and-password login (a separate Auth0
 * database connection), like Facebook and Instagram: the same email can hold a
 * different password in each product. Every sign-in through that connection is
 * decided here and never reaches the Onesa Identity registry, so it can only
 * ever produce a PasoFi customer token. Staff keep the shared Onesa login.
 */
const pasofiCustomerAcr = "urn:onesa:authentication:pasofi-customer";
// The production settings are public identifiers (the connection name, the
// public PasoFi client ID, its callbacks and the PasoFi API), so they live
// here rather than in Action secrets. An Action secret with the same name
// replaces one; an empty secret turns the PasoFi login off.
const pasofiCustomerDefaults = {
  PASOFI_CUSTOMER_CONNECTION: "pasofi-customers",
  PASOFI_CUSTOMER_CLIENTS: "X5RLaFllkhATu8iAWBsNJTw2a7cSIk0u",
  PASOFI_CUSTOMER_AUDIENCE: "https://api.pasofi.mobile.onesa.eu",
  PASOFI_CUSTOMER_CALLBACKS: "https://pasofi.mobile.onesa.eu/onesa-callback.html," +
    "https://hotspot.pasofi.mobile.onesa.eu/onesa-callback.html," +
    "https://pasofi.mobile.onesa.eu/native/onesa-callback.html," +
    "com.onesa.pasofi.identity://login/callback",
};
function pasofiCustomerSettings(secrets) {
  const settings = { ...pasofiCustomerDefaults };
  for (const key of [...Object.keys(pasofiCustomerDefaults), "PASOFI_SHARED_CUSTOMER_LOGIN"])
    if (secrets && Object.hasOwn(secrets, key)) settings[key] = secrets[key];
  return settings;
}
function pasofiCustomerList(value) {
  return typeof value === "string" ? value.split(",").map((item) => item.trim()).filter(Boolean) : [];
}
// A stable customer ID derived from the provider's immutable user ID, so a
// first sign-in needs no stored state and two parallel sign-ins agree.
async function pasofiCustomerId(userId) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256",
    new TextEncoder().encode("onesa:pasofi-customer-login:v1\0" + userId)));
  digest[6] = (digest[6] & 0x0f) | 0x80; // RFC 9562 version 8 (custom, name-based)
  digest[8] = (digest[8] & 0x3f) | 0x80; // RFC 9562 variant
  const hex = Array.from(digest.subarray(0, 16), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return hex.slice(0, 8) + "-" + hex.slice(8, 12) + "-" + hex.slice(12, 16) + "-" + hex.slice(16, 20) + "-" + hex.slice(20);
}
async function applyPasoFiCustomerLogin(event, api, continuing) {
  const settings = pasofiCustomerSettings(event.secrets);
  const connection = settings.PASOFI_CUSTOMER_CONNECTION;
  if (typeof connection !== "string" || !connection) return false;
  const transaction = event.transaction || {};
  const refresh = transaction.protocol === "oauth2-refresh-token";
  const requested = Array.isArray(transaction.acr_values) ? transaction.acr_values
    : String(transaction.acr_values || "").split(/\s+/).filter(Boolean);
  if (event.connection?.name !== connection) {
    // Once PasoFi customers have moved, the shared Onesa login no longer
    // issues new PasoFi customer sign-ins.
    if (settings.PASOFI_SHARED_CUSTOMER_LOGIN === "closed" && !refresh && requested.includes(pasofiCustomerAcr)) {
      api.access.deny("PasoFi sign-in has moved. Return to PasoFi and sign in again.");
      return true;
    }
    return false;
  }
  const deny = () => {
    api.access.deny("PasoFi sign-in is unavailable for this application.");
    return true;
  };
  const audience = settings.PASOFI_CUSTOMER_AUDIENCE;
  if (continuing || event.connection?.strategy !== "auth0" ||
      !pasofiCustomerList(settings.PASOFI_CUSTOMER_CLIENTS).includes(event.client?.client_id) ||
      typeof audience !== "string" || !audience || event.resource_server?.identifier !== audience ||
      Object.hasOwn(event.request?.query || {}, "audience") && event.request.query.audience !== audience ||
      typeof event.user?.user_id !== "string" || !/^auth0\|[A-Za-z0-9_-]{1,128}$/.test(event.user.user_id) ||
      typeof api.accessToken?.setCustomClaim !== "function") return deny();
  if (!refresh && (transaction.protocol !== "oidc-basic-profile" ||
      requested.length !== 1 || requested[0] !== pasofiCustomerAcr ||
      !pasofiCustomerList(settings.PASOFI_CUSTOMER_CALLBACKS).includes(transaction.redirect_uri))) return deny();
  if (event.user.email_verified !== true) {
    // PasoFi shows its own "verify your email" guidance for this reason.
    api.access.deny("PasoFi email verification is required.");
    return true;
  }
  const ns = "https://onesa.eu/claims/";
  api.accessToken.setCustomClaim(ns + "user_id", await pasofiCustomerId(event.user.user_id));
  api.accessToken.setCustomClaim(ns + "products", ["pasofi"]);
  api.accessToken.setCustomClaim(ns + "roles", ["customer"]);
  api.accessToken.setCustomClaim(ns + "realm", "pasofi-customer");
  return true;
}
// END PASOFI CUSTOMER LOGIN
/**
 * Infrastructure applications authorize against the existing Portal resource.
 * Cloudflare Access and the Portainer owner client have independent bindings.
 */
function infrastructureAudience(event) {
  const secrets = event.secrets || {};
  const id = event.client?.client_id;
  const access = Boolean(id && id === secrets.INFRASTRUCTURE_SSO_CLIENT_ID);
  const portainer = Boolean(id && id === secrets.PORTAINER_SSO_CLIENT_ID);
  if (!access && !portainer)
    return { infrastructure: false, audience: event.resource_server?.identifier || "" };
  if (typeof id !== "string" || !/^[A-Za-z0-9_-]{16,128}$/.test(id))
    throw Error("Invalid infrastructure client binding");
  if (portainer && (access || !secrets.PORTAINER_SSO_OWNER_SUB ||
      event.user?.user_id !== secrets.PORTAINER_SSO_OWNER_SUB ||
      event.resource_server?.identifier))
    throw Error("Invalid Portainer owner binding");
  const value = secrets.INFRASTRUCTURE_SSO_AUDIENCE;
  const url = new URL(value);
  if (url.protocol !== "https:" || value !== url.origin ||
      url.username || url.password || url.search || url.hash ||
      (event.resource_server?.identifier && event.resource_server.identifier !== value))
    throw Error("Invalid infrastructure audience");
  return { infrastructure: true, portainer, audience: value };
}

async function verificationDenial(event, policyOrigin, policyKey) {
  const subject = event.user?.user_id;
  const query = event.request?.query;
  const now = Date.now();
  const freshPassword = (event.authentication?.methods || []).some(method => {
    const timestamp = Date.parse(method.timestamp);
    return method.name === "pwd" && timestamp <= now && now - timestamp <= 300000;
  });
  const infrastructure = event.client?.client_id === event.secrets.INFRASTRUCTURE_SSO_CLIENT_ID ||
    event.client?.client_id === event.secrets.PORTAINER_SSO_CLIENT_ID;
  if (!event.secrets.ACCOUNT_CLIENT_ID ||
      event.client?.client_id !== event.secrets.ACCOUNT_CLIENT_ID ||
      infrastructure ||
      event.resource_server?.identifier ||
      event.transaction?.protocol !== "oidc-basic-profile") {
    // A person who has just entered their own password in a product sign-in
    // (often straight after signing up) is told what is missing. The product
    // shows its own "verify your email" guidance; no email is sent from here.
    if (!infrastructure && freshPassword && event.connection?.strategy === "auth0" &&
        event.transaction?.protocol === "oidc-basic-profile" &&
        typeof subject === "string" && /^auth0\|[A-Za-z0-9_-]{1,128}$/.test(subject))
      return "Onesa email verification is required.";
    return "Onesa access is unavailable for this application.";
  }

  if (event.connection?.strategy !== "auth0" || !freshPassword ||
      query?.onesa_email_verification !== "resend" || !event.transaction.prompt?.includes("login") ||
      (query.max_age !== "0" && query.max_age !== 0) ||
      typeof subject !== "string" || !/^auth0\|[A-Za-z0-9_-]{1,128}$/.test(subject))
    return "Onesa email verification is required.";

  try {
    const response = await fetch(policyOrigin + "/internal/email-verification", {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(6500),
      headers: { authorization: "Bearer " + policyKey, "content-type": "application/json" },
      body: JSON.stringify({ subject, client: event.client.client_id }),
    });
    if (response.status === 202) return "Onesa email verification request accepted.";
    if (response.status === 429) return "Onesa email verification request is rate limited.";
  } catch {
    // A retry never grants access when the email provider is unavailable.
  }
  return "Onesa email verification request unavailable.";
}

// POLICY_URL and POLICY_KEY belong in the Action secret store.
// BEGIN FARMER LOCAL MFA
const farmerMfaPurpose = "farmer-sensitive-mfa";
const farmerMfaAcr = "http://schemas.openid.net/pape/policies/2007/06/multi-factor";
// One authenticator code lasts this long on an internal staff tool, within the
// same Auth0 browser session (Identity holds the record and its real time).
const staffFactorSession = 8 * 3600;
const staffTools = ["portal", "internal-documents", "engineering-documents", "security"];
function authSessionId(event) {
  const id = event.session?.id;
  return typeof id === "string" && id.length >= 8 && id.length <= 512 ? id : undefined;
}
// Auth0 names no browser session when it renews an ordinary refresh token. For
// the confidential clients listed here the rule gives every sign-in with a code
// a random name. Identity remembers the code under it, and the client gets it in
// the ID token, keeps it on its server and sends it back with a renewal. It is
// only a lookup key: Identity still needs a code this same person entered at
// that sign-in less than eight hours ago. It must not be the browser session:
// after a withdrawal, a new code there would let the earlier sign-ins in again.
// Never list a public client: anybody can send any value as one.
const renewalSessionClients = new Map([["rvtdn6j5HU9UoOAtKqwwap0zScztP42a", "ai"]]);
const renewalSessionClaim = "https://onesa.eu/session";
function renewalSessionId(event) {
  const body = event.request?.body || {};
  const id = body.onesa_session;
  const product = renewalSessionClients.get(event.client?.client_id);
  return event.transaction?.protocol === "oauth2-refresh-token" && event.session?.id == null &&
    product !== undefined && body.onesa_product === product &&
    typeof id === "string" && /^[^\s\x00-\x1f\x7f-\x9f]{8,512}$/.test(id) ? id : undefined;
}
// A product asking for a fresh factor (step-up ACR, or forced re-authentication)
// never reuses an earlier code.
function freshFactorRequested(event) {
  const transaction = event.transaction || {};
  const query = event.request?.query || {};
  const words = value => Array.isArray(value) ? value : String(value || "").split(/\s+/).filter(Boolean);
  return words(transaction.acr_values).includes(farmerMfaAcr) ||
    [...words(transaction.prompt), ...words(query.prompt)].includes("login") ||
    String(query.max_age ?? "") === "0";
}
// A trusted browser may complete only an ordinary sign-in. Any step-up (forced
// re-authentication, max_age=0, or an ACR) asks for a code. Company Portal
// and PasoFi Staff send the multi-factor ACR on every sign-in, so for them
// that ACR alone is the ordinary sign-in. PasoFi Staff also always asks for a
// password from the last five minutes (max_age=300). Their step-ups add
// prompt=login and max_age=0. Internal Documents has no step-up: it sends
// prompt=login only to ask for the password again after someone signs out or
// switches account, so that is an ordinary sign-in too.
function trustableSignIn(event, product) {
  const transaction = event.transaction || {};
  const query = event.request?.query || {};
  const words = value => Array.isArray(value) ? value : String(value || "").split(/\s+/).filter(Boolean);
  const acr = words(transaction.acr_values);
  const ordinaryMaxAge = query.max_age === undefined || product === "pasofi" && query.max_age === "300";
  const forced = [...words(transaction.prompt), ...words(query.prompt)].includes("login");
  if (transaction.protocol !== "oidc-basic-profile" ||
      forced && product !== "internal-documents" || !ordinaryMaxAge) return false;
  return acr.length === 0 ||
    (product === "portal" || product === "pasofi") && acr.length === 1 && acr[0] === farmerMfaAcr;
}
// When the password last changed in Auth0; trust from before then ends.
function passwordChangedAt(event) {
  const changed = Date.parse(event.user?.last_password_reset ?? "");
  return Number.isSafeInteger(changed) && changed > 0 ? changed : undefined;
}
// Identity gives the browser that did the code step a one-time receipt in the
// address back to Auth0. Passing it on shows that the same browser continues,
// so a code step finished in somebody else's browser is worth nothing. Like
// `state`, it is read from wherever Auth0 puts the parameters of /continue.
function browserReceipt(event) {
  const receipt = event.request?.query?.onesa_browser_receipt ?? event.request?.body?.onesa_browser_receipt;
  return typeof receipt === "string" && /^[\w-]{43}$/.test(receipt) ? receipt : undefined;
}
function farmerMfaRequested(event, continuing) {
  const transaction = event.transaction || {};
  const requested = Array.isArray(transaction.acr_values) ? transaction.acr_values
    : String(transaction.acr_values || "").split(/\s+/).filter(Boolean);
  return transaction.protocol !== "oauth2-refresh-token" && requested.includes(farmerMfaAcr) ||
    continuing && Object.hasOwn(transaction.metadata || {}, "onesa_farmer_mfa_purpose");
}

async function farmerMfaProof(event, api, policyOrigin, policyKey, audience, continuing) {
  const transaction = event.transaction || {};
  if (transaction.protocol !== "oidc-basic-profile") throw Error("Interactive Farmer verification required");
  let nonce, started;
  if (continuing) {
    const metadata = transaction.metadata || {};
    nonce = metadata.onesa_farmer_mfa_nonce;
    started = metadata.onesa_farmer_mfa_started;
    if (metadata.onesa_farmer_mfa_purpose !== farmerMfaPurpose ||
        !Number.isSafeInteger(started) || started <= 0 || started > Date.now() || Date.now() - started >= 300000)
      throw Error("Farmer verification expired");
  } else {
    const requested = Array.isArray(transaction.acr_values) ? transaction.acr_values
      : String(transaction.acr_values || "").split(/\s+/).filter(Boolean);
    const prompts = Array.isArray(transaction.prompt) ? transaction.prompt
      : String(transaction.prompt || "").split(/\s+/).filter(Boolean);
    const query = event.request?.query || {};
    nonce = query.nonce;
    if (requested.length !== 1 || requested[0] !== farmerMfaAcr || !prompts.includes("login") ||
        prompts.includes("none") || (query.max_age !== "0" && query.max_age !== 0) ||
        typeof api.transaction?.setMetadata !== "function" || !api.redirect?.canRedirect())
      throw Error("Fresh Farmer verification required");
    started = Date.now();
  }
  if (typeof nonce !== "string" || !/^[A-Za-z0-9_-]{32,128}$/.test(nonce))
    throw Error("Original Farmer nonce required");
  const body = { subject: event.user.user_id, clientId: event.client.client_id, audience,
    purpose: farmerMfaPurpose, nonce };
  if (continuing) {
    body.state = event.request?.query?.state ?? event.request?.body?.state;
    // This purpose uses the existing server-held state continuation only.
    if (typeof body.state !== "string" || event.request?.body?.onesa_factor_receipt !== undefined)
      throw Error("Farmer continuation unavailable");
    body.browserReceipt = browserReceipt(event);
  } else {
    // Primitive transaction metadata survives the provider redirect. Browser
    // return parameters cannot replace the original intent, nonce or time.
    api.transaction.setMetadata("onesa_farmer_mfa_purpose", farmerMfaPurpose);
    api.transaction.setMetadata("onesa_farmer_mfa_nonce", nonce);
    api.transaction.setMetadata("onesa_farmer_mfa_started", started);
    body.continuation = "state";
    body.bindBrowser = true;
    body.allowEnrollment = (event.authentication?.methods || []).some(method => {
      const authenticated = Date.parse(method.timestamp);
      return method.name === "pwd" && authenticated <= started && started - authenticated <= 300000;
    });
  }
  const response = await fetch(policyOrigin + "/internal/pasofi-authenticator/" + (continuing ? "finish" : "start"), {
    method: "POST", redirect: "error", signal: AbortSignal.timeout(3500),
    headers: { authorization: "Bearer " + policyKey, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Error("Farmer factor refused");
  const proof = await response.json();
  if (!continuing) {
    if (typeof proof.ticket !== "string" || !/^[\w-]{43}$/.test(proof.ticket)) throw Error("Invalid Farmer ticket");
  } else {
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(proof.mfaTime) || proof.mfaTime < Math.floor(started / 1000) ||
        proof.mfaTime > now || now - proof.mfaTime >= 300) throw Error("Fresh Farmer factor required");
  }
  return proof;
}
// END FARMER LOCAL MFA

// Onesa Account's public client ID. Auth0 gives an Account sign-in without an
// audience its tenant-domain UserInfo resource, which the policy service does
// not treat as Account's own, and Account checks the person's status itself
// after sign-in. A verified Account sign-in therefore needs no policy call.
// This matches the production Action since 2026-12 (v19).
const accountClientId = "rJDO4bCpQpsJpcIhjMrniqobc5ELEup3";

async function applyPolicy(event, api, continuing = false) {
  if (await applyDirectInfrastructureRole(event, api, continuing)) return;
  if (await applyCloudflareInfrastructureRole(event, api, continuing)) return;
  if (await applyPasoFiCustomerLogin(event, api, continuing)) return;
  if (!continuing && event.client?.client_id === accountClientId &&
      event.user?.email_verified === true && event.transaction?.protocol === "oidc-basic-profile" &&
      !event.request?.query?.audience) return;
  const deny = () =>
    api.access.deny("Onesa access is unavailable for this application.");
  const { POLICY_URL, POLICY_ORIGIN, POLICY_KEY } = event.secrets || {};
  if (
    !POLICY_URL ||
    !POLICY_ORIGIN ||
    !POLICY_KEY
  )
    return deny();
  let decision, policyOrigin, resourceAudience;
  let infrastructure = false;
  let portainer = false;
  try {
    const url = new URL(POLICY_URL);
    const origin = new URL(POLICY_ORIGIN);
    // POLICY_KEY is a bearer credential. Require a separately configured,
    // canonical HTTPS origin as well as the one exact endpoint; a path-only
    // check would still leak the key if POLICY_URL named an attacker host.
    if (
      origin.protocol !== "https:" ||
      origin.username ||
      origin.password ||
      origin.pathname !== "/" ||
      origin.search ||
      origin.hash ||
      url.origin !== origin.origin ||
      url.pathname !== "/internal/decision" ||
      url.search ||
      url.hash ||
      url.username ||
      url.password
    )
      return deny();
    if (event.user?.email_verified !== true)
      return api.access.deny(await verificationDenial(event, origin.origin, POLICY_KEY));
    const audience = infrastructureAudience(event);
    policyOrigin = origin.origin;
    resourceAudience = audience.audience;
    infrastructure = audience.infrastructure;
    portainer = audience.portainer === true;
    const enrollment = !continuing && !infrastructure &&
      event.transaction?.protocol === "oidc-basic-profile" &&
      typeof event.transaction.redirect_uri === "string" && typeof event.user.email === "string"
      ? {
          verified: true,
          protocol: event.transaction.protocol,
          redirectUri: event.transaction.redirect_uri,
          email: event.user.email,
        }
      : undefined;
    const result = await fetch(url, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(3500),
      headers: {
        authorization: "Bearer " + POLICY_KEY,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        subject: event.user.user_id,
        audience: audience.audience,
        client: event.client.client_id,
        enrollment,
        // Selects a product on a shared API audience. Auth0 has already
        // matched it against this client's allowed callbacks.
        redirectUri: typeof event.transaction?.redirect_uri === "string" ? event.transaction.redirect_uri : undefined,
        // Lets Identity recognise a code already entered in this browser
        // session, for internal staff tools and products that opted in. A
        // refresh names the session its refresh token was issued in, if any.
        session: ["oidc-basic-profile", "oauth2-refresh-token"].includes(event.transaction?.protocol)
          ? authSessionId(event) ?? renewalSessionId(event) : undefined,
        // A refresh has no redirect URI. An application that shares its API
        // audience names its product in the token request instead; Identity
        // accepts only a registered member product and the person's own grant.
        refreshProduct: event.transaction?.protocol === "oauth2-refresh-token" &&
          typeof event.request?.body?.onesa_product === "string" &&
          /^[a-z][a-z-]{0,31}$/.test(event.request.body.onesa_product) ? event.request.body.onesa_product : undefined,
        // The service interprets this only for the exact registered Farmer
        // resource and suppresses enrollment before any registration effect.
        authenticationIntent: farmerMfaRequested(event, continuing) ? farmerMfaPurpose : undefined,
      }),
    });
    if (!result.ok) return deny();
    decision = await result.json();
  } catch {
    return deny();
  }
  const ns = "https://onesa.eu/claims/";
  if (infrastructure && (
    event.transaction?.protocol !== "oidc-basic-profile" ||
    decision?.product !== "portal" ||
    !Array.isArray(decision.roles) ||
    decision.roles.length !== 1 ||
    !["administrator", "owner"].includes(decision.roles[0])
  )) return deny();
  const transaction = event.transaction || {};
  const requested = Array.isArray(transaction.acr_values)
    ? transaction.acr_values
    : String(transaction.acr_values || "").split(/\s+/).filter(Boolean);
  if (decision.product === "pasofi" && requested.includes("urn:onesa:authentication:pasofi-customer") &&
      transaction.protocol !== "oauth2-refresh-token") {
    // A customer transaction can only lose privileges. The staff entry
    // still requires its own authorization and fresh authenticator proof.
    const roles = decision.roles;
    const customer = Array.isArray(roles) && (roles.length === 1 &&
      ["customer", "admin", "administrator"].includes(roles[0]) ||
      roles.length === 2 && roles.includes("customer") && roles.includes("agent"));
    if (continuing || requested.length !== 1 || transaction.protocol !== "oidc-basic-profile" ||
        !decision.user_id || !customer) return deny();
    api.accessToken.setCustomClaim(ns + "user_id", decision.user_id);
    api.accessToken.setCustomClaim(ns + "products", ["pasofi"]);
    api.accessToken.setCustomClaim(ns + "roles", ["customer"]);
    return;
  }
  // Token issuance time is not evidence of a fresh factor.
  const observed = (event.authentication?.methods || [])
    .filter((m) => m.name === "mfa")
    .map((m) => Date.parse(m.timestamp))
    .filter(Number.isFinite);
  const latest = observed.length ? Math.max(...observed) : 0;
  const pasoFiRenewal = decision.product === "pasofi" && decision.platform_administrator !== true &&
    event.transaction?.protocol === "oauth2-refresh-token";
  let mfaTime = !pasoFiRenewal && latest > 0 && latest <= Date.now() ? Math.floor(latest / 1000) : 0;
  const now = Math.floor(Date.now() / 1000);
  const farmerFactor = decision.product === "farmer" && farmerMfaRequested(event, continuing);
  if (farmerFactor) {
    try {
      const proof = await farmerMfaProof(event, api, policyOrigin, POLICY_KEY, resourceAudience, continuing);
      if (!continuing)
        return api.redirect.sendUserTo(policyOrigin + "/account/pasofi-authenticator", { query: { ticket: proof.ticket } });
      mfaTime = proof.mfaTime;
    } catch { return deny(); }
  }
  // Auth0's free plan has no second factor enabled here, so every privileged
  // product role verifies with Identity's authenticator during sign-in.
  const localProductFactor = decision.require_mfa === true &&
    event.transaction?.protocol === "oidc-basic-profile";
  // A session sent by the client counts only for that client's own product.
  const sentSession = decision.product === renewalSessionClients.get(event.client?.client_id) &&
    renewalSessionId(event) !== undefined;
  // For these products a remembered code serves renewals only. It ends when the
  // password changes, because Auth0 keeps refresh tokens valid then.
  const renewalOnly = [...renewalSessionClients.values()].includes(decision.product);
  // Identity returns factor_time only for an internal staff tool or a product
  // that opted in (factor_session), never for a platform administrator, and
  // only for a code entered in this same Auth0 session.
  const rememberedFactor = !continuing && !farmerFactor && decision.require_mfa === true &&
    decision.platform_administrator !== true &&
    (staffTools.includes(decision.product) || decision.factor_session === true) &&
    (authSessionId(event) !== undefined || sentSession) &&
    !(renewalOnly && passwordChangedAt(event) > decision.factor_time * 1000) &&
    // A step-up sign-in asks for a new code; a refresh cannot ask for one.
    (event.transaction?.protocol === "oauth2-refresh-token" || !freshFactorRequested(event)) &&
    Number.isSafeInteger(decision.factor_time) && decision.factor_time > 0 &&
    decision.factor_time <= now && now - decision.factor_time < staffFactorSession;
  const sessionFactor = rememberedFactor && localProductFactor && !renewalOnly;
  // A refresh keeps the session's code for its eight hours, so administrators
  // stay signed in; the product asks for a fresh code before sensitive changes.
  // PasoFi renews its staff sessions by its own rules.
  const refreshFactor = rememberedFactor && !pasoFiRenewal &&
    event.transaction?.protocol === "oauth2-refresh-token";
  if (event.transaction?.protocol === "oauth2-refresh-token" && decision.require_mfa === true)
    console.log("onesa refresh: session " + (authSessionId(event) ? "named" : sentSession ? "sent" : "absent") +
      ", factor " + (refreshFactor ? "kept" : "missing"));
  if ((sessionFactor || refreshFactor) && decision.factor_time > mfaTime) mfaTime = decision.factor_time;
  if (!farmerFactor && (continuing || (localProductFactor && !sessionFactor &&
      (decision.platform_administrator === true || !mfaTime || now - mfaTime >= 300)))) {
    if (!localProductFactor || !continuing && !api.redirect?.canRedirect()) return deny();
    const body = { subject: event.user.user_id, clientId: event.client.client_id, audience: resourceAudience,
      redirectUri: typeof event.transaction?.redirect_uri === "string" ? event.transaction.redirect_uri : undefined,
      session: authSessionId(event) };
    const phase = continuing ? "finish" : "start";
    if (continuing) {
      body.receipt = event.request?.body?.onesa_factor_receipt;
      body.state = event.request?.query?.state ?? event.request?.body?.state;
      if ((body.receipt !== undefined && typeof body.receipt !== "string") || typeof body.state !== "string") return deny();
      body.browserReceipt = browserReceipt(event);
      if (decision.product === renewalSessionClients.get(event.client?.client_id)) body.renewalSession = crypto.randomUUID();
    } else {
      body.continuation = "state";
      body.bindBrowser = true;
      body.allowEnrollment = (event.authentication?.methods || []).some(method => {
        const authenticated = Date.parse(method.timestamp);
        return method.name === "pwd" && authenticated <= Date.now() && Date.now() - authenticated <= 300000;
      });
      // Identity decides whether the browser is trusted; the Action only says
      // that this is an ordinary sign-in and when the password last changed.
      if (trustableSignIn(event, decision.product)) body.trust = "sign-in";
      body.passwordChangedAt = passwordChangedAt(event);
    }
    try {
      const response = await fetch(policyOrigin + "/internal/pasofi-authenticator/" + phase, {
        method: "POST", redirect: "error", signal: AbortSignal.timeout(3500),
        headers: { authorization: "Bearer " + POLICY_KEY, "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!response.ok) return deny();
      const proof = await response.json();
      if (!continuing) {
        if (typeof proof.ticket !== "string" || !/^[\w-]{43}$/.test(proof.ticket)) return deny();
        return api.redirect.sendUserTo(policyOrigin + "/account/pasofi-authenticator", { query: { ticket: proof.ticket } });
      }
      if (!Number.isSafeInteger(proof.mfaTime) || proof.mfaTime > now || now - proof.mfaTime >= 300) return deny();
      mfaTime = proof.mfaTime;
      // The exact name Identity just remembered this code under, if it does.
      if (body.renewalSession) api.idToken.setCustomClaim(renewalSessionClaim, body.renewalSession);
    } catch {
      return deny();
    }
  }
  if (!pasoFiRenewal && (decision.require_mfa === true || infrastructure) &&
      (!mfaTime || mfaTime > Math.floor(Date.now() / 1000) ||
       Math.floor(Date.now() / 1000) - mfaTime > (sessionFactor || refreshFactor ? staffFactorSession : 300))) return deny();
  const operation = transaction.protocol !== "oauth2-refresh-token" &&
    requested.includes("urn:onesa:authentication:operation-mfa");
  if (operation) {
    const metadata = transaction.metadata || {};
    const nonce = metadata.onesa_operation_mfa_nonce;
    const minimum = metadata.onesa_operation_mfa_minimum;
    if (transaction.protocol !== "oidc-basic-profile" || decision.product !== "portal" ||
        !mfaTime || !Number.isSafeInteger(minimum) || minimum <= 0 || latest < minimum ||
        typeof nonce !== "string" || !/^[A-Za-z0-9_-]{32,128}$/.test(nonce)) return deny();
  }
  if (decision.selfservice === true) {
    if (mfaTime) api.idToken.setCustomClaim(ns + "mfa_time", mfaTime);
    return;
  }
  if (!decision.user_id || !decision.product || !Array.isArray(decision.roles))
    return deny();
  // Portainer uses standard UserInfo for its separately provisioned owner.
  if (portainer) return;
  // Cloudflare evaluates this signed ID-token claim; email or a normal Portal
  // session is never sufficient. No implicit grant or self-service decision.
  if (infrastructure) {
    if (!api.idToken?.setCustomClaim) return deny();
    api.idToken.setCustomClaim(ns + "infrastructure_admin", "approved");
  }
  if (mfaTime) api.accessToken.setCustomClaim(ns + "mfa_time", mfaTime);
  if (decision.platform_administrator === true && decision.require_mfa === true && mfaTime &&
      decision.roles.length === 1 && decision.roles[0] === "administrator")
    api.accessToken.setCustomClaim(ns + "platform_administrator", true);
  if (decision.portal_staff_registration === true && decision.product === "portal" &&
      decision.require_mfa === true && decision.roles.length === 1 && decision.roles[0] === "administrator")
    api.accessToken.setCustomClaim(ns + "portal_staff_registration", true);
  if (operation)
    api.accessToken.setCustomClaim(ns + "operation_mfa_nonce", transaction.metadata.onesa_operation_mfa_nonce);
  for (const [name, value] of Object.entries({
    user_id: decision.user_id,
    products: [decision.product],
    roles: decision.roles,
  }))
    api.accessToken.setCustomClaim(ns + name, value);
}

exports.onExecutePostLogin = async function (event, api) { return applyPolicy(event, api); };
exports.onContinuePostLogin = async function (event, api) { return applyPolicy(event, api, true); };
