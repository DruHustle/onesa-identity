# Product sign-in

Web backends can share a confidential OAuth client and native apps can share a
public client. Each app starts Authorization Code with S256, state, nonce and
its API audience. The provider returns to the app's exact allowlisted callback.
The app restores the initiating screen. Create account uses the same flow with
`screen_hint=signup`.

Identity's resource registry binds each audience to a product and allowed
clients. A self-service resource can opt in with `enrollmentCallbacks`, an
array of `{ "client": "...", "redirectUri": "https://app.example.test/callback" }`
entries. An app can list its private-use scheme instead, such as
`eu.example.app://signin/callback`; the scheme must be a reverse domain name,
so one without a dot is refused. Staging and the `members` of a shared audience
accept HTTPS callbacks only. Identity does not start with an entry it refuses,
so try a changed registry on a copy first, and take new entries out before
going back to an older version. A callback belongs to one product, whose
website and app clients may share it, and must also be in the provider
allowlist. Use the same policy origin and credential for the pre-registration
and login Actions. Hosted sign-up events can leave out `redirect_uri`; a client
with a registered callback is then enough to sign up, and the first sign-in
still needs the exact callback. A verified interactive transaction binds
the provider subject to an Identity ID and issues the starting product's
ordinary role. Existing grants, revocations and account status remain
authoritative. Staff tools and all privileged roles require approval.

Product APIs validate the access token's issuer, audience, expiry and RS256
signature. The signed `user_id`, `products` and `roles` claims identify the
account and the permitted product role. Staff and admin entry requires a
second factor. Sensitive operations require a fresh factor in the appropriate
authorization context. [Admin sessions and step-up](admin-sessions.md) explains
how a product keeps administrators signed in for up to eight hours and asks
for a fresh code only before sensitive changes.

The session target is a five-minute access token and rotating refresh tokens
with a 30-day idle and absolute limit. A refresh rechecks the existing grant
and cannot enroll an account. For a role that needs a second factor, a refresh
succeeds only while the code from its sign-in session still counts (see
[Admin sessions and step-up](admin-sessions.md)). Web backends keep tokens encrypted server-side
behind an opaque secure cookie. Native clients use platform-protected
credentials or an opaque session with server-side token storage. Sign-out
clears the local session, revokes the refresh token and ends the provider
session at an allowlisted return URL.

## Platform administrators

Platform grants are assigned in the existing Identity administration console.
A second platform administrator with a fresh factor must perform changes.
Existing Identity administrators keep their current console permissions.
Each API audience must opt in with `platformAdmin: true` after its role and
MFA checks are qualified. The access token carries the audience's administrator
role and a signed `platform_administrator` claim. A platform administrator
transaction needs MFA before it can mint this claim.

To establish or recover platform access when no active platform administrator
remains, use `migration/platform-admin.js` from the protected Identity host.
Supply two distinct active Identity administrators with verified links to the
configured issuer and an independently approved owner receipt. Confirm the
store backup and both administrators' MFA first. Then verify both can sign in.
The command records each grant in the audit journal and clears old Identity
sessions. Normal assignment and revocation use the console.

## PasoFi customer login

PasoFi customers sign in with their own email and password, held in a
separate Auth0 database connection (`pasofi-customers`). It works like
Facebook and Instagram: the same email can have a different password in
PasoFi and in other Onesa products, and a PasoFi password reset changes only
the PasoFi password. PasoFi staff and administrators keep the shared Onesa
login with its second factor.

The connection is enabled only on the dedicated PasoFi application, which
PasoFi's web, hotspot and app sign-in all use. Shared applications never get
it, because a request that does not name one of several database
connections can land in the wrong store.

`auth0/post-login.cjs` decides every PasoFi-login transaction itself and never
calls Identity's registry. It requires the configured client, the PasoFi API
audience, the PasoFi customer ACR and a listed callback for interactive
sign-in, and a verified email. It issues `user_id` (a UUID derived from the
provider user ID), `products: ["pasofi"]`, `roles: ["customer"]` and
`realm: "pasofi-customer"`. PasoFi stores these customers under their own
issuer namespace and rejects realm tokens on every staff path.
`auth0/pre-registration.cjs` allows sign-up on that connection only from the
PasoFi application, through a listed PasoFi callback. Hosted sign-up events
can leave out `redirect_uri` (and `response_type`). Auth0 has then already
matched the callback to the PasoFi application's allowed callbacks, so the
PasoFi client ID is enough. A callback that is present must still be listed.
A refused sign-up logs the failed checks and the shape of the inputs, never
personal data, in under 256 characters, which is all Auth0 keeps of an
execution's logs (`GET /api/v2/actions/executions/{id}`).

Create the connection with the `password_options` password settings, like
`Username-Password-Authentication`. With the older `passwordPolicy` and
`password_complexity_options`, hosted sign-up fails with "some body keys are
invalid" and leaves no tenant log. A connection `PATCH` replaces the whole
`options` object, so send all of it.

Signing up with an email that already has an account on the connection shows
"This email is already registered. Sign in instead." For a database connection,
Auth0 reports that case on the sign-up page as `auth0-users-validation`, not
`email-in-use`, and otherwise shows a generic "Something went wrong". The
tenant log still says "The user already exists." Both keys carry the message in
`auth0/branding/text.json`.

Settings (both Actions unless noted). The production values are public
identifiers, so the Actions carry them in code. An Action secret with the same
name replaces one for another tenant, and an empty secret turns the PasoFi
login off. Do not add or edit these as Action secrets on the production
tenant: sending a secrets list to the Management API removes every secret left
out of it, and existing values cannot be read back.

| Setting | Production value |
|---|---|
| `PASOFI_CUSTOMER_CONNECTION` | `pasofi-customers` |
| `PASOFI_CUSTOMER_CLIENTS` | `X5RLaFllkhATu8iAWBsNJTw2a7cSIk0u` (the public "PasoFi" application) |
| `PASOFI_CUSTOMER_CALLBACKS` | the web, hotspot and app callbacks of that application |
| `PASOFI_CUSTOMER_AUDIENCE` | `https://api.pasofi.mobile.onesa.eu` (post-login only) |
| `PASOFI_SHARED_CUSTOMER_LOGIN` | unset; `closed` once no PasoFi customer uses the shared login (post-login only) |

Deploy Action changes with a code-only update (`PATCH` with `code` and no
`secrets`), then deploy the action; secrets are kept unchanged.

PasoFi deletes a closed account's login itself through the Management API
after checking that the user belongs to the PasoFi connection.
