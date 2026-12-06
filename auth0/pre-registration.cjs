// Bind to Auth0 Pre User Registration for the Onesa database/passwordless connections.
async function registeredApplication(event, transaction) {
  const { POLICY_ORIGIN, POLICY_KEY } = event.secrets || {};
  if (!POLICY_ORIGIN || !POLICY_KEY || transaction.protocol !== "oidc-basic-profile" ||
      typeof transaction.redirect_uri !== "string" ||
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
      body: JSON.stringify({ client: event.client?.client_id, redirectUri: transaction.redirect_uri }),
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
function pasofiCustomerSignup(event) {
  const settings = event.secrets || {};
  const connection = settings.PASOFI_CUSTOMER_CONNECTION;
  if (typeof connection !== "string" || !connection || event.connection?.name !== connection) return undefined;
  const list = (value) => typeof value === "string" ? value.split(",").map((item) => item.trim()).filter(Boolean) : [];
  const transaction = event.transaction;
  return Boolean(transaction && typeof transaction === "object" && !Array.isArray(transaction) &&
    transaction.protocol === "oidc-basic-profile" &&
    (transaction.response_type === undefined ||
      (Array.isArray(transaction.response_type) &&
        transaction.response_type.length === 1 && transaction.response_type[0] === "code")) &&
    // Auth0 has already matched the callback to the initiating application.
    (event.client?.client_id === undefined || list(settings.PASOFI_CUSTOMER_CLIENTS).includes(event.client.client_id)) &&
    list(settings.PASOFI_CUSTOMER_CALLBACKS).includes(transaction.redirect_uri));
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
