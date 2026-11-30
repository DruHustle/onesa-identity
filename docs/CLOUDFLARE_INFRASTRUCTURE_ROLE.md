# Cloudflare infrastructure role assertion

**Superseded for it-infrastructure.onesa.eu on November 30, 2026:** the owner
requested direct Onesa email/password sign-in without Cloudflare Access.
See [DIRECT_INFRASTRUCTURE_SIGNIN.md](DIRECT_INFRASTRUCTURE_SIGNIN.md). This
document records the preceding deployment and retained rollback mechanism;
its Cloudflare MFA requirements apply only while that old gate is active.

The infrastructure dashboard can use an existing confidential Onesa client
already registered for the Portal resource. The Action adds a **role-only**
ID-token claim for one exact Cloudflare callback. Cloudflare Access remains
responsible for its independently enforced second factor.

This path is separate from the older dedicated-client integration in
[INFRASTRUCTURE_PORTAL_SSO.md](INFRASTRUCTURE_PORTAL_SSO.md). The claims have
different meanings and must not be substituted for one another:

| Claim | Meaning |
| --- | --- |
| https://onesa.eu/claims/infrastructure_role | Current live Portal administrator or owner role, for the configured Cloudflare callback only |
| https://onesa.eu/claims/infrastructure_admin | Legacy assertion issued only after the older Action's authorization and provider MFA checks |

The role-only branch never emits the legacy assertion, product API claims,
normal product roles, or an MFA timestamp. It does not call enrollment or
authenticator endpoints. Ordinary callbacks on the same client continue through
the existing product policy and MFA logic.

## Deployment checkpoint — 2026-11-30

| Item | Observed result |
| --- | --- |
| Auth0 Action | Onesa Identity Policy v13 deployed at 12:47 Europe/Berlin |
| Compatible live patch | Isolated role helper and entry hook added; the rest of the captured live Action preserved |
| Intranet client | Regular Web Application; authorization code enabled; Client Secret (Post); OIDC RS256 |
| Callback registration | Exact Cloudflare callback saved while preserving the two original callbacks |
| Live approved-subject Action test | Exact callback, no API audience and no MFA fixture produced only infrastructure_role=administrator |
| Live QA-subject Action test | access_denied |
| Separate Cloudflare provider | 6a4a3270-fe88-4c6c-b79c-a8bccf8caec4 created with canonical auth.onesa.eu endpoints, PKCE and only the new claim |
| Dashboard binding | Application a060c1fd-0461-4f19-b259-4c0833ef3287 uses only the new provider, automatic redirect and a four-hour session |
| Role policy | a751e118-460c-4ea0-9aee-abae536a06de includes administrator or owner only from the new provider; no extra include rules; require/exclude unchanged |
| Independent MFA | Both the application and policy explicitly enable totp/security_key with a four-hour session |
| Scope/readback | Saved configuration verified at 2026-11-30T11:49:23Z; the policy applies to one application; Portainer's allowed providers and updated_at are unchanged |
| Negative browser qualification | At 2026-11-30T11:50:01.717Z, the QA browser session used the exact Intranet client and Cloudflare callback with OIDC scopes and S256; Auth0 recorded Failed Login and denied the QA subject |
| Positive browser qualification | Fresh dashboard sign-in reaches Onesa login at auth.onesa.eu; the approved user's password/MFA entry and dashboard admission remain pending |

The v13 live candidate has SHA-256
db2012b5bd6fee0db991a7a9b5f73b8c0189e5048ebdbd31986cc2482921bc74.
These live Action tests establish the policy decision and emitted commands;
they do not establish that the user's browser completed Cloudflare MFA or
reached the dashboard. Keep the independent MFA requirements below while
qualifying the complete browser flow.

After the QA denial, Cloudflare displayed a generic user/group-fetch failure:
the preceding Auth0 denial left no authorization code to exchange. This
observation is not evidence of an incorrect provider secret. The QA session
was then signed out through the normal Account UI and Auth0 confirmation.

## Default UserInfo resource correction — 2026-11-30

The approved user's real login at 11:58:46 failed before the policy lookup.
Temporary Action versions v14/v15 confirmed that the client, callback, browser
code flow and verified email matched, and that neither request.query nor
request.body contained an audience. Auth0 nevertheless populated
resource_server.identifier with https://onesa.eu.auth0.com/userinfo.
This built-in profile resource is not a requested product API audience.
The earlier guard rejected every populated resource identifier; its passing
unit fixtures had omitted this real event shape.

The correction adds an optional, exact
CLOUDFLARE_INFRASTRUCTURE_USERINFO_RESOURCE setting. Only a canonical HTTPS
native Auth0 tenant origin followed by /userinfo is valid, without credentials,
an explicit port, a query or a fragment. A matching callback may have no
resource identifier or that exact configured profile identifier. Other resource
identifiers and every explicit query/body audience remain denied. The setting
does not activate the branch without the required client, callback and Portal
audience bindings.

The clean v2 live candidate is reconstructed from the original captured Action
plus the corrected helper and entry hook. It contains none of the temporary
diagnostic code. Repository and live-candidate tests cover the actual
default-profile shape, the unset optional setting, a different tenant/API
resource, explicit audiences and malformed profile URLs.

| Correction checkpoint | Observed result |
| --- | --- |
| Auth0 deployment | Onesa Identity Policy Version 16 deployed on November 30 at 13:18 Europe/Berlin; the Action reports up to date |
| Exact profile binding | CLOUDFLARE_INFRASTRUCTURE_USERINFO_RESOURCE configured as https://onesa.eu.auth0.com/userinfo |
| Clean source | Temporary v14/v15 diagnostic code removed |
| Live default-profile tests | The approved subject received only infrastructure_role=administrator; the QA subject was denied |
| Browser qualification | The real browser retry and successful dashboard admission remained pending at this checkpoint |

The deployed clean v2 source has SHA-256
ae1f48b99f6312792615eba599a4b33fd3a0fc8a532cc53540dfccfec5c5d92f.
The live Action tests verify role issuance and denial with the actual resource
context; they do not establish a completed Cloudflare MFA or dashboard session.

## Action settings

Set the three required nonsecret bindings below in the existing Policy Action
settings store. They default to off. A missing or invalid required value cannot
produce a role claim. Configure the optional fourth value when the tenant
supplies its built-in profile resource; leaving it unset allows only an absent
resource identifier.

| Setting | Reviewed production value |
| --- | --- |
| CLOUDFLARE_INFRASTRUCTURE_CLIENT_ID | TD2esCUCjqrcbphJs7Lyo8VWyDuJiiS0 |
| CLOUDFLARE_INFRASTRUCTURE_CALLBACK | https://andrewgotora.cloudflareaccess.com/cdn-cgi/access/callback |
| CLOUDFLARE_INFRASTRUCTURE_AUDIENCE | https://api.portal.onesa.eu |
| CLOUDFLARE_INFRASTRUCTURE_USERINFO_RESOURCE (optional) | https://onesa.eu.auth0.com/userinfo |

Keep the existing POLICY_URL, POLICY_ORIGIN and POLICY_KEY values in the Action
secret store. The new branch accepts only the configured canonical HTTPS policy
origin and its exact /internal/decision endpoint. The bearer credential is
never sent to a different destination or followed through a redirect.

The callback selector uses Auth0's transaction.redirect_uri, not
request.query.redirect_uri. Only the exact client and callback enter this path.
That transaction must use the browser authorization-code protocol, have a
verified email and provider subject, and contain no explicit audience in
request.query or request.body. Its resource_server.identifier may be absent
or equal to the exact configured default profile resource; every other value
is denied. Redirect continuations, refresh-token and noninteractive grants
cannot use this role-only branch.

The policy request contains only subject, client and the fixed configured
Portal audience. The response must contain user_id, product=portal and exactly
one role, administrator or owner. A self-service decision, missing grant,
revocation, suspension, other product, viewer/editor role, malformed response,
timeout or service failure cannot produce the role claim.

## Required Cloudflare enforcement

The role claim alone is not sufficient authorization to the dashboard. Access
must require the claim from the dedicated dashboard OIDC provider **and**
enforce independent MFA before admitting the request.

The reviewed target is it-infrastructure.onesa.eu. Its existing Access
configuration uses a four-hour application session and a four-hour independent
MFA session with totp or security_key; MFA is not disabled. Preserve those
settings. A lower-level policy override must not disable or weaken them.
Independent MFA is not the Authentication Method policy selector, which
only checks methods reported by the identity provider.

Use a distinct Cloudflare OIDC provider for this dashboard with the existing
Intranet client and the canonical auth.onesa.eu issuer. Extract
https://onesa.eu/claims/infrastructure_role. Bind the administrator/owner
claim rules to that exact provider. Do not change the client on the existing
provider used by Portainer. No new Auth0 application, paid Auth0 MFA feature,
Identity backend release, resource registry change or platform administrator
grant is required for this path.

Cloudflare documents independent MFA, application/policy enforcement and policy
precedence in:

- https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/independent-mfa/
- https://developers.cloudflare.com/cloudflare-one/access-controls/policies/mfa-requirements/
- https://developers.cloudflare.com/reference-architecture/design-guides/identity-gated-edge/

## Staged activation and rollback

1. Confirm the live Portal policy decision for the actual provider subject and
   existing Intranet client. Do not substitute email identity or grant
   additional roles to solve a client-registration error.
2. Confirm that the Intranet client supports confidential OIDC code exchange.
   Add the exact Cloudflare callback while preserving its existing callbacks,
   client settings and credentials.
3. Capture the bound live Policy Action. Add only the role helper and its entry
   hook before existing shortcuts; preserve every other live flow. Set the
   three required values above and the observed native UserInfo resource when
   present. Do not replace the whole live Action with a repository
   revision that contains unrelated changes.
4. Run the focused tests below and the Auth0 Action tests against the live
   policy service. A successful synthetic Action test proves policy and claim
   logic, not a user's completed authentication or MFA.
5. Create the separate dashboard OIDC provider, extract the new role claim,
   and configure the dashboard's claim rules for that provider. Retain the
   effective independent MFA and four-hour session requirements throughout
   activation. Preserve the Portainer provider and application configuration.
6. Qualify a fresh browser sign-in: Onesa email/password, the configured
   Cloudflare second factor or valid enrolled-factor session, then the protected
   dashboard. Check Access's actual admission record. Test a viewer/unapproved
   account, missing role claim and missing factor; all must remain denied.
7. Check ordinary Account, Portal and PasoFi sign-in. Record the deployed Action
   version, target provider/policy, effective MFA configuration and browser
   result. Do not describe a source test or settings readback as completed
   browser qualification.

Rollback restores the captured Policy Action and the target dashboard's
previous provider/policy binding, while keeping its MFA and session settings.
Removing a grant stops subsequent role issuance. Revoke the affected Access
session when immediate removal is needed; existing Access cookies have their
own lifetime.

## Regression checks

Run the repository checks:

    npm run check
    node --test test/infrastructure-role.test.js test/infrastructure-sso.test.js test/operation-mfa.test.js

To test a compatible patch against a separately captured live Action, pass
INFRASTRUCTURE_LIVE_POLICY_BEFORE and INFRASTRUCTURE_LIVE_POLICY_CANDIDATE
as absolute paths to the focused test. The suite runs the same success and
denial matrix against both implementations, verifies that removing the helper
and single hook exactly restores the capture, and compares ordinary Account,
Portal MFA, PasoFi customer/staff/continuation/refresh and verification behavior.

No test should insert a simulated MFA timestamp into a production transaction
or treat a role claim as evidence that a second factor completed.
