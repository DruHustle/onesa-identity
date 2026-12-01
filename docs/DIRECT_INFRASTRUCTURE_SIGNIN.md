# Direct Onesa sign-in for the infrastructure dashboard

On November 30, 2026, the owner requested that Cloudflare Access leave the
infrastructure sign-in flow and that the dashboard use Onesa email/password
without a second-factor prompt. This supersedes the Cloudflare Access design
for **it-infrastructure.onesa.eu**. Other products and the separate Portainer
application retain their existing authentication policies.

The direct Action branch supplies the dashboard with the currently approved
Portal administrator or owner role. The application must establish and enforce
its own verified OIDC session before its Cloudflare Access gate is removed.
It must not treat merely being behind Cloudflare, an email match, or the old
Access cookie as authorization.

## Exact identity contract

| Item | Value |
| --- | --- |
| Application origin | https://it-infrastructure.onesa.eu |
| Canonical OIDC issuer | https://auth.onesa.eu/ |
| Existing confidential Intranet client | TD2esCUCjqrcbphJs7Lyo8VWyDuJiiS0 |
| Callback | https://it-infrastructure.onesa.eu/auth/callback |
| Flow | Authorization Code with S256 PKCE, state and nonce |
| Requested scopes | openid profile email |
| Login connection | Username-Password-Authentication in the Onesa Auth0 tenant |
| API audience | None requested by the browser |
| Authorization lookup | Existing Portal resource at https://api.portal.onesa.eu |
| Required ID-token claim | https://onesa.eu/claims/infrastructure_role |
| Accepted claim values | administrator or owner |
| Required assigned grant | https://onesa.eu/claims/infrastructure_grant = assigned |

The claim is an authorization assertion for this application callback only. It
does not assert MFA and is not a product API permission. Neither an MFA time
nor the older infrastructure_admin claim is emitted. The dashboard must not
forward its ID token as authorization to another product API.

The Action does not force a fresh password on every visit. A valid existing
Onesa database session may be reused, and an expired session returns to the
ordinary Onesa login page. Social connections, unverified email, continuation
events, refresh grants and noninteractive grants cannot use this direct branch.

The direct branch asks the existing Identity decision endpoint to check the
active linked subject for an explicit Portal administrator or owner grant, a
managed Portal administrator assignment, or a platform administrator grant
where the Portal resource enables platform administration. A customer
registration or a shared registration tier alone does not grant infrastructure
access. The Worker accepts the resulting grant for up to five minutes after
token issuance. Grant removal takes effect by the next code exchange within
that bound.

Deploy the decision endpoint first. Qualify the bound direct Action with an
existing approved administrator and a verified unprivileged user, then deploy
the Worker that requires the signed assigned-grant claim. Rotating the Worker's
session key invalidates all dashboard sessions immediately when required.

Verified email may use any domain, including external providers. The approved
Onesa subject and its grant determine eligibility.

## Action settings

Add these settings to the existing Onesa Identity Policy Action. They are
explicit bindings rather than secrets, but use the same protected settings
store as the existing policy configuration.

| Setting | Production value |
| --- | --- |
| INFRASTRUCTURE_DIRECT_CLIENT_ID | TD2esCUCjqrcbphJs7Lyo8VWyDuJiiS0 |
| INFRASTRUCTURE_DIRECT_CALLBACK | https://it-infrastructure.onesa.eu/auth/callback |
| INFRASTRUCTURE_DIRECT_AUDIENCE | https://api.portal.onesa.eu |
| INFRASTRUCTURE_DIRECT_USERINFO_RESOURCE | https://onesa.eu.auth0.com/userinfo |

The client and Auth0's trusted transaction.redirect_uri must match exactly.
The callback also has a fixed literal check for this production application;
changing both the setting and incoming transaction cannot broaden it to an
unrelated host, path, port, query or fragment. Missing client/callback settings
leave all existing flows untouched.

Keep POLICY_URL, POLICY_ORIGIN and POLICY_KEY unchanged. The branch sends only
the authenticated subject, registered client and fixed Portal audience to the
existing internal policy endpoint. It never enrolls a user, assigns a role,
calls an authenticator endpoint, or trusts a browser-supplied audience. Each
login requires an active live Portal administrator or owner decision. Missing
or revoked grants, another product's administrator, a viewer/editor, a
self-service response, an ambiguous role, an outage or malformed response are
denied.

Auth0 may populate its native UserInfo resource even when the authorization
request has no API audience. The branch accepts either no resource identifier
or the exact configured native UserInfo URL. Every explicit query/body
audience and every other resource remains denied. The profile setting must be
a canonical HTTPS native Auth0 tenant URL ending exactly in /userinfo.

## Application session and cutover

The application must validate the code exchange, the ID-token signature and
RS256 algorithm, canonical issuer, client audience, expiry, nonce and role.
It must bind state and the PKCE verifier to a short-lived login transaction,
use Secure/HttpOnly cookies, limit return paths to its own origin, and keep the
confidential client credential in a Worker secret. Tokens and authorization
codes must not appear in logs or browser storage.

1. Preserve the current Action and Cloudflare application/policy configuration
   for a reversible cutover. Keep the existing CF-scoped helper until the
   direct path is qualified.
2. Add the exact direct callback and appropriate same-origin logout URL to
   the existing Intranet client, preserving its other registered callbacks.
3. Patch the captured live v16 Action with only the new direct helper and
   its entry hook. The rest of v16, including ordinary Account, Portal and
   PasoFi logic, must remain byte-for-byte unchanged.
4. Configure the four bindings, run local regression tests, and use Auth0's
   built-in test against the real approved subject and an unapproved subject.
   Passing synthetic tests do not prove a browser session.
5. Deploy the application's own session and administrator gate before removing
   the target Cloudflare Access application. Confirm an unauthenticated request
   cannot retrieve its private dashboard or private API responses.
6. Remove Cloudflare Access from this target's request path and complete a real
   direct sign-in. Verify an approved administrator reaches the dashboard after
   the Onesa email/password step, an unauthorized user remains denied, logout
   clears the application session, and no alternate hostname exposes private
   content. Preserve the separate Portainer application and product policies.

If application qualification fails, restore the captured target Access gate
before reverting the app authentication. Never roll back to a public private
dashboard. Role revocation takes effect on subsequent authorization issuance;
the application's session lifetime and immediate session invalidation must be
accounted for separately.

## Deployment checkpoint — 2026-11-30

This change builds on the v16-compatible UserInfo correction in merged PR #76.
The direct live Action adds one isolated helper and one entry hook. Removing
those additions restores the v16 capture byte-for-byte; the historical
Cloudflare helper and other product policy paths are unchanged.

| Item | Observed result |
| --- | --- |
| Auth0 Action | Onesa Identity Policy Version 17 deployed on November 30 at 15:20 Europe/Berlin; the dashboard reports up to date with Deploy disabled |
| Direct bindings | All four settings above configured; exact direct callback and signed-out URL saved in the existing Intranet client |
| Approved-subject Action test | Actual approved Yahoo subject, database connection, exact native UserInfo resource and no MFA methods produced only infrastructure_role=administrator; 244 ms |
| Unauthorized-subject Action test | QA customer denied with AccessDenied; 156 ms |
| Application gate | Worker version c98e34b5-2bf4-4fcf-b28c-575e5b4f875e deployed at 100% on 2026-11-30T14:25:13Z (15:25:13 Europe/Berlin); deployed bundle read back against the reviewed source |
| Cloudflare Access removal | Target application a060c1fd-0461-4f19-b259-4c0833ef3287 deleted after the application's own gate was deployed |
| Anonymous API check | Before an application session existed, /api/status denied access with the response {"error":"sign_in_required"} |
| Direct browser admission | Visiting / reused the approved Yahoo user's existing Auth0 database session and opened the infrastructure dashboard with ADMINISTRATOR shown and live health JavaScript succeeding |
| Observed login path | The successful direct browser flow showed no Cloudflare Access page or MFA prompt |

The deployed direct Action source has SHA-256
c46cd47ad8d99b7279c0eac2c108eaa200dfa81cd09a4047525d84c952de92d6.

The browser result establishes direct admission using an existing approved
Onesa database session and denial of an anonymous private API request. A fresh
password entry and logout were **not exercised in this browser check**. The
unauthorized-customer result above is an Auth0 built-in Action test, not a
completed negative browser login. These limits remain distinct from the
automated session tests and source validation.

## Validation

Run:

    npm run check
    node --test test/infrastructure-direct.test.js test/infrastructure-role.test.js test/infrastructure-sso.test.js test/operation-mfa.test.js

For compatible live-source qualification, set both
INFRASTRUCTURE_DIRECT_LIVE_POLICY_BEFORE and
INFRASTRUCTURE_DIRECT_LIVE_POLICY_CANDIDATE to the currently deployed Action
and the proposed direct-helper replacement. The same matrix then checks both repository and live
source, exact preservation outside the patch, and unchanged Account, Portal,
Cloudflare and PasoFi decisions.
