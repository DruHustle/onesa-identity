# Admin sessions and step-up

Administrators and staff (every role for which Identity's decision says
`require_mfa`) enter an Onesa authenticator code when they sign in. Identity
can remember the verification time for the Auth0 browser session. It
stores only a hash of the session ID, and keeps the timestamp for up to eight hours. A
product in the factor-session set uses that remembered code twice:

- A later sign-in in the same session reuses the code, so no new code is
  needed.
- A refresh-token exchange keeps the code, so the person stays signed in.

Each new access token carries `mfa_time`: the real time of that code, never a
newer one. The product asks for a fresh code only before sensitive changes.

Internal staff tools are always in the set: Portal, Internal and Engineering
Documents, and Security. Any other product joins once it is ready, as
described below. Until then nothing changes for it: Auth0 refuses its admin
refreshes, so administrators sign in again after five minutes.

## Portal browser preference

On the Portal code screen, select **Trust this browser for up to 8 hours** on
a private device to reuse verification within that Auth0 session. Portal trust
is separate from existing verification in other products. Leaving it
unchecked clears remembered staff verification for that session when the
challenge completes. Enrollment and recovery codes cannot grant trust.
Platform administrator sign-ins and sensitive operations still need fresh
verification. A five-minute Portal access token can expire independently.
Sign in again using the existing Onesa session to obtain another one.

## When the remembered code stops counting

- Eight hours after it was entered. A fresh code in the same session starts a
  new eight hours.
- At once for every session of the account, when an administrator resets the
  account's authenticator, or the account is deleted.
- When the account is suspended or the role is removed. Identity then
  returns no decision, so the refresh is refused.
- In another browser or device, or after signing out and in again. That is
  another Auth0 session, which needs its own code.
- When a refresh names no session at all.

Platform administrators get no remembered code. They verify at every
sign-in, and their refreshes are refused. PasoFi renews staff sessions by its
own rules, which are unchanged.

For each privileged refresh, the post-login Action logs one line that names
no person: `onesa refresh: session named|absent, factor kept|missing`.
Auth0 does not promise `event.session.id` during a refresh on every plan.
If the log says `session absent`, refreshes still end after five minutes,
while sign-in reuse keeps working.

## What a product must do before it joins

1. **Ordinary admin access.** Accept an admin or staff token whose
   `mfa_time` is up to eight hours old, instead of five minutes. Require
   `0 < mfa_time <= iat <= now` and `now - mfa_time < 28800`. Keep every
   other check: signature, issuer, audience, expiry, `products` and `roles`.
   Let your own session last no longer than `mfa_time + 8 h`. Portal
   already does this, with `min(exp, now + 300, mfa_time + 28800)`.
2. **Refresh.** Refresh as today. Identity rechecks the grant at every
   refresh. On `invalid_grant` or `access_denied`, clear the local session
   and send the person to sign in.
3. **Sensitive changes (step-up).** Some actions need a code from the last
   five minutes, entered after the action was started:
   - changing roles or access;
   - deleting or exporting records;
   - security settings;
   - money movements.

   For these, require `now - mfa_time < 300` and `mfa_time >= started`. If
   the code is older, answer with 403 and a reason the app can act on.
   Security uses the header `X-Onesa-Auth-Requirement: mfa`. Then start a
   new authorization request with the same client, audience and callback,
   plus `acr_values=http://schemas.openid.net/pape/policies/2007/06/multi-factor`.
   Keep `state` and `nonce` bound to the pending change.

   Identity never reuses a remembered code for that request. While the Auth0
   session lasts, the person enters one code and no password. Apply the
   change only with the new token.

   Portal's operation MFA and Farmer's sensitive-action MFA already work this
   way, with their own ACRs.
4. **Sign-out.** Revoke the refresh token (`POST /oauth/revoke`) and end the
   provider session (`/oidc/logout`), as today.
5. **Join.** Ask the Identity readiness session to set
   `"factorSession": true` on the product's entry in `RESOURCE_CLIENTS_JSON`.
   For a product that shares an audience, set it on the product's own member
   entry. Try it on staging first.
