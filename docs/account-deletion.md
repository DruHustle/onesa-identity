# Account deletion, backup codes and authenticator reset

## What a person sees
- `https://account.onesa.eu/delete-account` is public, so app stores and people who can't sign in can read it. Add `?product=pasofi` to show it in PasoFi's look, with PasoFi's support line.
- A product's "Delete account" link (`/account/closure`) opens that page, or goes straight into the flow when the person is already signed in.
- The flow is `/account/delete`:
  1. The person confirms it's them:
     - People with an authenticator enter a code.
     - Everyone else enters their password again, through `/confirm-sign-in` (Auth0 `prompt=login`, `max_age=0`). The password must have been entered during that flow; the confirmation lasts 5 minutes.
  2. One confirmation lists the apps that lose access.
  3. The done page shows a reference (`DEL-XXXX-XXXX`) and the date 30 days later by which the deletion must be finished.
- From that moment, access is suspended, every grant is revoked and all sessions end.

## What an Identity administrator does
`/admin` → **Deletion requests** lists open requests, oldest first, with days left (or how long overdue). Each one has 12 steps: Auth0, Portal, Internal Documents, PasoFi, Security, Farmer, Logistics, Factory, Mobile, AI, Drone and Robot.

1. **Onesa sign-in (Auth0).**
   - **Remove Auth0 sign-in** deletes the Auth0 user through the Management API, using the verification M2M client. That needs the `delete:users` scope on its Management API grant.
   - Without that scope, delete the user in the Auth0 dashboard (User Management → Users) and choose **Record outcome → Mark done**.
2. **Each product.** Delete or anonymise the person's data in that product, then mark the step done with a short note of what was removed. Use **Mark failed** with the reason if something blocks it. A failed step can be retried and marked done later.
3. **Finish deletion.** This appears only when every step is done. It removes what Identity itself holds:
   - the email address, which becomes `deleted-<id>@deleted.invalid`;
   - the sign-in links, the authenticator, sessions, limits and invitations.

   The account id stays as a pseudonymous anchor, and the audit log is kept, so `verifyAuditChain()` still passes. The same email can later create a new, unrelated account.

Every step is recorded in the audit log as `account-deletion-step` or `complete-account-deletion`.

## Backup codes
People with an authenticator can create 10 backup codes under **Account security → Backup codes**.
- Creating them needs a code from the app in the last 5 minutes. The codes are shown once.
- Each code works once, in place of a 6-digit code, on every Onesa code page: Account, staff tools, PasoFi Staff and Smart Farmer.
- Creating new codes cancels all earlier ones.
- Wrong backup codes count toward the same lockout as wrong 6-digit codes.
- Identity stores only a keyed hash of each code (HMAC with a key derived from the authenticator key), so the database alone can't be used to guess them.
- The audit log records `backup-codes-created` (count and how many were replaced) and `backup-code-used` (how many are left). It never stores the codes.
- An administrator's authenticator reset, and finishing an account deletion, remove the codes.

## Lost authenticator
Under `/admin` → account → **Reset authenticator**, an Identity administrator can remove someone else's authenticator; you can't reset your own. Only do it after confirming who's asking, for example by calling a number you already have for them.

The reset signs them out everywhere. They set up a new authenticator at their next staff or administrator sign-in. The reset is recorded in the audit log as `authenticator-reset`.

## Still for the owner
- Retention periods for the records the law requires us to keep. The public page says "for as long as the law requires" until they're set.
- Whether to grant `delete:users` to the verification M2M client, which is a tenant change.
