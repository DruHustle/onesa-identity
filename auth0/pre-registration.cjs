// Bind to Auth0 Pre User Registration for the Onesa database/passwordless connections.
async function registeredApplication(event, transaction) {
  const { POLICY_ORIGIN, POLICY_KEY } = event.secrets || {};
  // Hosted sign-up events can leave out redirect_uri (seen live on 2026-12-06).
  // Auth0 has already matched the callback to the application's own allowed
  // callbacks, so Identity then decides by the application alone. A callback
  // that is present must be registered.
  const redirect = transaction.redirect_uri;
  const noRedirect = redirect === undefined || redirect === null || redirect === "";
  const client = event.client?.client_id;
  if (!POLICY_ORIGIN || !POLICY_KEY || transaction.protocol !== "oidc-basic-profile" ||
      (noRedirect ? typeof client !== "string" || !client : typeof redirect !== "string") ||
      (transaction.response_type !== undefined &&
        (!Array.isArray(transaction.response_type) ||
          transaction.response_type.length !== 1 || transaction.response_type[0] !== "code"))) return false;
  try {
    const origin = new URL(POLICY_ORIGIN);
    if (origin.protocol !== "https:" || ![origin.origin, origin.origin + "/"].includes(POLICY_ORIGIN))
      return false;
    const response = await fetch(origin.origin + "/internal/signup-entry", {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(3500),
      headers: { authorization: "Bearer " + POLICY_KEY, "content-type": "application/json" },
      body: JSON.stringify({ client, redirectUri: noRedirect ? undefined : redirect }),
    });
    return response.status === 204;
  } catch {
    return false;
  }
}

// BEGIN PASOFI CUSTOMER LOGIN
// The PasoFi customer login is its own user store. Sign-up there is only for
// PasoFi's own sign-in pages (web, hotspot and app callbacks) and never needs
// Onesa Identity. Returns undefined for every other connection.
// The production settings are public identifiers, so they live here; an Action
// secret with the same name replaces one, and an empty secret turns it off.
const pasofiCustomerDefaults = {
  PASOFI_CUSTOMER_CONNECTION: "pasofi-customers",
  PASOFI_CUSTOMER_CLIENTS: "X5RLaFllkhATu8iAWBsNJTw2a7cSIk0u",
  PASOFI_CUSTOMER_CALLBACKS: "https://pasofi.mobile.onesa.eu/onesa-callback.html," +
    "https://hotspot.pasofi.mobile.onesa.eu/onesa-callback.html," +
    "https://pasofi.mobile.onesa.eu/native/onesa-callback.html," +
    "com.onesa.pasofi.identity://login/callback",
};
function pasofiCustomerSignup(event) {
  const settings = { ...pasofiCustomerDefaults };
  for (const key of Object.keys(pasofiCustomerDefaults))
    if (event.secrets && Object.hasOwn(event.secrets, key)) settings[key] = event.secrets[key];
  const connection = settings.PASOFI_CUSTOMER_CONNECTION;
  if (typeof connection !== "string" || !connection || event.connection?.name !== connection) return undefined;
  const list = (value) => typeof value === "string" ? value.split(",").map((item) => item.trim()).filter(Boolean) : [];
  const transaction = event.transaction;
  const valid = Boolean(transaction && typeof transaction === "object" && !Array.isArray(transaction));
  const clientId = event.client?.client_id;
  const knownClient = typeof clientId === "string" && list(settings.PASOFI_CUSTOMER_CLIENTS).includes(clientId);
  const redirect = valid ? transaction.redirect_uri : undefined;
  const noRedirect = redirect === undefined || redirect === null || redirect === "";
  const checks = {
    transaction: valid,
    protocol: valid && transaction.protocol === "oidc-basic-profile",
    responseType: valid && (transaction.response_type === undefined ||
      (Array.isArray(transaction.response_type) &&
        transaction.response_type.length === 1 && transaction.response_type[0] === "code")),
    client: clientId === undefined || knownClient,
    // Hosted sign-up events can leave out redirect_uri (seen live on
    // 2026-12-06). Auth0 has already matched the callback to the application's
    // own allowed callbacks, so a PasoFi client is enough then; a callback that
    // is present must still be one of PasoFi's.
    callback: valid && (noRedirect ? knownClient : list(settings.PASOFI_CUSTOMER_CALLBACKS).includes(redirect)),
  };
  const allowed = Object.values(checks).every(Boolean);
  if (!allowed || noRedirect) {
    // The failed checks and the shape of the inputs, never personal data.
    // Auth0 keeps 256 characters of an execution's logs, so this stays short.
    const kind = (value) => Array.isArray(value) ? "array" : value === null ? "null" : typeof value;
    let host = null, path = null;
    try { ({ host, pathname: path } = new URL(redirect)); } catch {}
    // Keys: f failed checks, r redirect type, h host, p path, c client ID type,
    // k known PasoFi client, t response_type type, o overridden settings.
    console.log(JSON.stringify({ event: allowed ? "pasofi_signup_by_client" : "pasofi_signup_checks",
      f: Object.keys(checks).filter((key) => !checks[key]), r: kind(redirect),
      h: host && host.slice(0, 40), p: path && path.slice(0, 28), c: kind(clientId), k: knownClient,
      t: valid ? kind(transaction.response_type) : null,
      o: Object.keys(pasofiCustomerDefaults).filter((key) => event.secrets && Object.hasOwn(event.secrets, key)).length }));
  }
  return allowed;
}
// END PASOFI CUSTOMER LOGIN

exports.onExecutePreUserRegistration = async (event, api) => {
  const pasofi = pasofiCustomerSignup(event);
  if (pasofi === true) return;
  if (pasofi === false) {
    console.log(JSON.stringify({ event: "pasofi_customer_signup_denied" }));
    return api.access.deny("pasofi_customer_registration_required", "Sign-up is unavailable from this page.");
  }
  const { ACCOUNT_CLIENT_ID, ACCOUNT_CALLBACK_URL } = event.secrets || {};
  const transaction = event.transaction;
  let reason;
  if (!ACCOUNT_CLIENT_ID) {
    reason = "account_client_unconfigured";
  } else if (!transaction || typeof transaction !== "object" || Array.isArray(transaction)) {
    reason = "hosted_transaction_missing";
  } else if (event.client?.client_id === ACCOUNT_CLIENT_ID) {
    return;
  } else if (
    event.client?.client_id === undefined &&
    ACCOUNT_CALLBACK_URL &&
    transaction.redirect_uri === ACCOUNT_CALLBACK_URL &&
    transaction.protocol === "oidc-basic-profile" &&
    (transaction.response_type === undefined ||
      (Array.isArray(transaction.response_type) &&
        transaction.response_type.length === 1 && transaction.response_type[0] === "code"))
  ) {
    // Auth0 validates this redirect against the initiating application's
    // allowlist. Configure it only when this exact URL is unique to Account.
    return;
  } else if (await registeredApplication(event, transaction)) {
    return;
  } else if (event.client?.client_id !== undefined) {
    reason = "account_client_mismatch";
  } else {
    reason = "account_callback_unconfirmed";
  }
  console.log(JSON.stringify({ event: "onesa_signup_entry_denied", reason }));
  return api.access.deny("onesa_account_registration_required", "Registration is unavailable from this application.");
};
