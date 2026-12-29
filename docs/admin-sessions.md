# Admin sessions and step-up

Administrators and staff (every role for which Identity's decision says
`require_mfa`) enter an Onesa authenticator code when they sign in. Identity
remembers that code against the Auth0 browser session it was entered in. It
stores only a hash of the session ID, and keeps the code for eight hours. A
product in the factor-session set uses that remembered code twice:

- A later sign-in in the same session reuses the code, so no new code is
  needed. Onesa AI is the exception: see "Onesa AI: renewals only".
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
- At once for every session of the account (database triggers, whatever code
  makes the change), when:
  - the authenticator is replaced by its owner, or reset or removed by an
    administrator;
  - the account is suspended, rejected or deleted;
  - a role is changed or removed, also one that came from a registration, a
    product administrator role is removed, or a registration, administrator or
    staff request is revoked or rejected;
  - the person removes a trusted browser, or uses **Sign out everywhere**.

  Restoring the account or the role later does not bring the code back. A new
  code entered later in the same browser session counts there like any other: for
  sign-ins, and for refreshes in which Auth0 names that session. An earlier Onesa
  AI sign-in stays out for good (below).
- While the account is suspended or the role is missing, Identity also returns
  no decision, so a refresh is refused in any case.
- In another browser or device, or after Auth0 ended the session and the person
  signed in again. That is another Auth0 session, which needs its own code.
- When a refresh names no session. Auth0 names none when it renews an ordinary
  refresh token, so only Onesa AI's refreshes, which name their own, keep a code
  today.

A changed password does not remove remembered codes at once, because Auth0 does
not tell Identity. Auth0 ends its own sessions and Onesa AI's refreshes are
refused (below). At the person's next code step in any product, the Action passes
the time of the change on, and Identity then ends trusted browsers and forgets
every code from before it.

**Two people, one browser.** Identity keeps one code for each Auth0 session,
together with the person who entered it. Auth0 can keep the same session when
somebody else signs in in that browser. The later person's code then replaces
the earlier one, and the earlier person is asked again. Nobody can use the other
person's code. Onesa AI's refreshes are not affected, because each sign-in there
has its own name (below). Test with a second account only in a separate browser
profile.

Platform administrators get no remembered code. They verify at every
sign-in, and their refreshes are refused. PasoFi renews staff sessions by its
own rules, which are unchanged.

For each privileged refresh, the post-login Action logs one line of fixed
words, never a name or a session:
`onesa refresh: session named|sent|absent, factor kept|missing`. `named` means
Auth0 named the session, `sent` that Onesa AI's server did, `absent` that
nobody did. After `absent`, refreshes still end after five minutes, while
sign-in reuse keeps working.

## Onesa AI: renewals only

Onesa AI's server keeps an administrator signed in for the eight hours of one
code, although Auth0 names no session at a refresh:

1. At a sign-in with a code through Onesa AI's confidential client, the Action
   makes a random name for this one sign-in and passes it to `/finish` as
   `renewalSession`. Identity remembers the code under that name, beside the
   browser session. The Action puts the same name into the ID token, as the claim
   `https://onesa.eu/session`. No other client or product gets this claim. It is
   neither Auth0's session nor the ID token's `sid`.
2. The AI server keeps it in its encrypted sign-in record, for administrators
   only, and carries it through every renewal. It never reaches a browser, the
   phone app or a log.
3. At an administrator's renewal the server sends it as the form field
   `onesa_session`, next to `onesa_product=ai`.
4. The Action uses that field only on a refresh, only when Auth0 named no
   session itself, only for the clients in `renewalSessionClients`
   (`auth0/post-login.cjs`) with their own product, and only as a string of 8
   to 512 characters without spaces or control characters. Anything else is
   refused as before. **Never list a public client:** anybody can send any
   value as one.

The value is a lookup key, not a proof. Identity still needs a code by the same
person at that sign-in, less than eight hours old. A refresh writes nothing, and
no later code is ever remembered under an earlier name, so the eight hours always
count from the sign-in's own code.

This is also why the name is not the browser session. When access is withdrawn,
Identity forgets the code under every name of that person. If the names were
browser sessions, the person's next code in the same browser would let the
earlier sign-ins in again: a phone approved from that browser, or a copied
record. With a name for each sign-in they stay out, and only the new sign-in
counts. Should Auth0 ever start to name the session itself at these refreshes
(the log then says `session named` for Onesa AI), this protection no longer
holds and the rule must change first.

Three rules hold only for Onesa AI:

- **A new sign-in always shows the code step** (or passes it in a trusted
  browser). Signing out of Onesa AI does not always end the Auth0 session, and
  the next person at that computer must not become administrator.
- **A password changed after the code ends the refreshes.** Auth0 keeps refresh
  tokens valid after a password change.
- **The refreshes work only with `factorSession: true`** on the AI entry. That
  is the on/off switch. Without it, administrators sign in again after about
  four minutes, and the log says `session sent, factor missing`. Never set
  `platformAdmin` on that entry: platform administrators get no remembered code.

A code entered for Onesa AI also counts at sign-ins to the staff tools and to
other products in the set, in the same browser session, as with any of them.

### What each sign-out ends

The first column of results is Onesa AI's. A Company Portal session follows the
remembered codes: it ends within five minutes where they are "All gone".

| Action | Onesa AI administrator session | Remembered codes | Auth0 session |
| --- | --- | --- | --- |
| Sign out in Onesa AI | Ends at once in this browser. A phone app approved from it stays signed in. | Stay, but no longer help Onesa AI. | Ends only if the AI server's browser sign-out is on and the person confirms at Auth0. |
| Sign out in Company Portal, Onesa Account or another product | **Goes on, for up to eight hours from its code** | Stay | Ends, where that product ends it |
| Sign out everywhere (Onesa Account) | Ends at the next refresh, within about five minutes | All gone | Ends in this browser only, if `AUTH0_LOGOUT_ENABLED` is on |
| Remove a trusted browser (Onesa Account) | Ends at the next refresh, on every device | All gone | Goes on |
| Change the password | Ends at the next refresh | Gone at the person's next code step | Auth0 ends it |
| Replace or reset the authenticator, suspend the account, change a role | Ends at the next refresh | All gone | Goes on |

Known limits, accepted for now: Onesa AI has no idle limit for administrators,
and signing out of another product does not sign them out of Onesa AI. On a
shared computer, sign out in Onesa AI itself.

### Release and undo

- **Identity first.** It adds the triggers at start-up to the existing database
  and forgets no code by starting. An older version works with them in place, but
  ignores the name of a sign-in: Onesa AI's refreshes are then refused.
- **The Action and the AI server** can follow in either order. An older AI
  server ignores the claim; an older Action ignores the field.
- **Then `factorSession: true`** on the AI entry. Before that, an administrator's
  refresh must already log `session sent, factor missing`.
- After publishing the Action, also check a **refresh**, not only sign-ins: an
  ordinary user in a product that refreshes, and a PasoFi staff session, each
  more than five minutes after signing in.
- To undo, remove `factorSession` first. Administrators then sign in again after
  about four minutes, as before. The Action, the AI server and Identity can be
  undone after that, each alone.

## Company Portal: a working day

Company Portal's server keeps a person signed in for the eight hours of one code
(owner request 2026-12-29), and asks Identity every five minutes whether that
sign-in still stands. It uses no refresh token, and Auth0 has no part in it.

1. **Name.** Right after a sign-in, the Portal server posts to
   `/internal/staff-session` with the new access token as the bearer and
   `{ audience, session }`. `session` is `portal:` and 43 random characters that
   only its server knows. Identity checks Auth0's signature, issuer, audience,
   application, product, person and age (under five minutes), and that the code
   from the token's `mfa_time` is still remembered for this person. It then
   remembers that code under the name too, once.
2. **Ask.** Later the server posts the same body without a token. The answer is
   `{ "active": true, user_id, product, roles, mfa_time }` or `{ "active": false }`,
   from the person's present role. Asking changes nothing and lengthens nothing.

Neither request needs a shared key. The token is Auth0's proof, and the name is a
secret in itself: 256 random bits, of which only a hash is stored. Whoever had one
would learn a role and could sign in to nothing.

Every Portal sign-in runs the code step, or passes it in a trusted browser, so
each one starts a new eight hours. A name ends with its code: everything under
"When the remembered code stops counting" ends the Portal session within five
minutes, and a later code in the same browser does not bring it back. A changed
password ends it at the person's next code step; **Sign out everywhere** ends it
within five minutes.

Only internal staff tools can use this. Platform administrators get no name.

If Identity cannot be reached at the sign-in, or is an older version, the Portal
session ends after five minutes, as before. Either side can be released first, and
Identity can be undone alone. Before undoing the Portal's API, follow the note in
the Portal's `docs/engineering/ONESA_ACCOUNT.md`.

## What a product must do before it joins

1. **Ordinary admin access.** Accept an admin or staff token whose
   `mfa_time` is up to eight hours old, instead of five minutes. Require
   `0 < mfa_time <= iat <= now` and `now - mfa_time < 28800`. Keep every
   other check: signature, issuer, audience, expiry, `products` and `roles`.
   Let your own session last no longer than `mfa_time + 8 h`. Portal
   already does this: five minutes from its token, and up to `mfa_time + 8 h`
   while Identity confirms the sign-in ("Company Portal: a working day").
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
   entry. Try it on staging first. The entry alone gives sign-in reuse; keeping
   the code through refreshes also needs a named session, as Onesa AI's server
   sends it.
