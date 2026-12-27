# Admin sessions and step-up

Administrators and staff (every role for which Identity's decision says
`require_mfa`) enter an Onesa authenticator code when they sign in. Identity
remembers that code against the Auth0 browser session it was entered in. It
stores only a hash of the session ID, and keeps the code for eight hours. A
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

## The code step belongs to one browser

The rule sends the browser to the code page with a ticket and Auth0's `state`.
Both are in the address, so whoever started the sign-in knows them. Without
more proof, someone who knows only the password could send that address to an
administrator, let the administrator finish the step (a trusted browser even
finishes it without a code) and then continue in their own browser.

So the step ends with a one-time receipt:

1. The Action asks for it at `/internal/pasofi-authenticator/start`
   (`bindBrowser: true`).
2. When the step is finished (typed code, backup code, first set-up or trusted
   browser), Identity makes a random receipt, stores only its hash with the
   pending step, and adds it as `onesa_browser_receipt` to the address that
   leads that browser back to Auth0's `/continue`.
3. The Action passes it to `/finish` as `browserReceipt`. Without the matching
   receipt Identity refuses. A refused try uses nothing up, so the right
   browser can still finish.

A finished step waits at most five minutes for the browser to go back to Auth0.
Everything that ends trust in a browser below, except a password change and the
30 days, also ends this person's waiting steps. The sign-in is then refused
once.

This holds for every sign-in with a code: staff tools, product administrators,
PasoFi staff, Farmer's sensitive actions and the phone apps, whose code page
and return to Auth0 happen in the same system browser.

It does not help against someone who talks an administrator into reading a code
out or typing it into a false page. It also relies on Auth0 not finishing a
sign-in in a browser that did not start it. Auth0 does not document this;
users report that `/continue` answers 401 there. If it did finish, the
tokens would still go to the administrator's browser, but Identity would
remember the code for the other person's Auth0 session, and a staff tool
would accept it there. The third check below covers this.

**Release order.** The Action asks for the receipt anew for each sign-in, so
neither part has to wait for the other, and there is no setting to switch.
Identity first and the Action second is the natural order; the protection
starts with the Action.

| Identity | Action | What happens |
| --- | --- | --- |
| new | old | No receipt is asked for, given or needed. As before. |
| old | new | Identity ignores the new fields. As before. |
| new | new | The receipt is required. |

Either part can be undone alone and in any order. A sign-in already on the
code page keeps the way it was started. Two cases are refused once, and the
person signs in again:

- a sign-in started by the new Action and continued by the old one, in the
  minutes after the Action was undone;
- a sign-in whose code was entered while Identity was undone, when the new
  Identity is back before the sign-in ends. To avoid it, wait five minutes
  before putting the new Identity back.

The Action asks for the receipt for every product at once. If Auth0 did not pass
it on, nobody could sign in with a code until the Action is undone. So have the
previous version of the Action ready to restore before publishing, publish at a
quiet time, make the first check within the same minute, and undo the Action at
once if it fails:

1. A staff sign-in with a code, and one in a trusted browser.
2. A PasoFi staff sign-in.
3. Start a sign-in to Internal Documents in one browser, open the code page's
   address in a second browser profile and enter the code there. Neither may
   end signed in. Then start the sign-in again in the first browser: it must
   ask for a code.

## Trusted browsers (30 days)

On the code page of an ordinary product sign-in, the person may tick
**Trust this browser for 30 days** (unticked by default; the hint says not to
tick it on a shared computer). After a correct code from the authenticator app
already set up, Identity:

- gives the browser a random token in the cookie `__Host-onesa-trusted-browser`
  (`Secure; HttpOnly; SameSite=Lax; Path=/`, 30 days, no `Domain`);
- stores only the token's SHA-256 hash in `trusted_browsers`, with the
  account, a hash bound to the current authenticator, a plain label such as
  "Chrome on Mac", and the times it was added, last used and ends.

At the next ordinary sign-in the Action sends that browser to the code page as
usual. The page finds the token for that account and authenticator and returns
the browser to Auth0 at once, without a code. The flow's verification time is
that moment, so the token's `mfa_time` is the time of the trusted check. One
cookie can hold the tokens of up to four accounts used in the same browser.

**Who may trust a browser:** anyone whose sign-in needs the code, platform
administrators included. On PasoFi every staff role may (administrator, agent
and support; the owner asked for it on agent sign-in on 21 Dec 2026). Agents
often sign in on shared site computers, so the box stays unticked and its hint
says not to tick it there. Someone with no PasoFi staff role never sees it.

**Never trusted:** step-ups (`prompt=login`, `max_age=0` or any other
`max_age`, any ACR except the plain multi-factor ACR that Company Portal and
PasoFi Staff send on every sign-in; PasoFi Staff's `max_age=300` is its
ordinary sign-in; Internal Documents sends a bare `prompt=login` only to ask for
the password again after a sign-out or an account switch, so that is ordinary
too), Portal operation and Farmer sensitive-action checks, a
first authenticator setup and a backup code.
Account's own checks (replacing the authenticator, backup codes, deleting the
account, the administrator console and its approvals) use their own code page
and never look at the cookie.

**Trust ends:**

- after 30 days, counted from when it was added;
- when the password changes: the Action sends Auth0's `last_password_reset`,
  and Identity removes trust added before it;
- when the authenticator is replaced, reset or removed;
- when the account is suspended or deleted, a grant is revoked or its role
  changes, a product administrator role is removed, or a registration or
  staff request is revoked or rejected (database triggers, whatever code
  makes the change);
- when the person removes it in Account security → Trusted browsers, or uses
  **Sign out everywhere**, which also ends every Account session and
  remembered code.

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
