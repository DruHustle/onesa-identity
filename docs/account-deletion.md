# Account deletion, backup codes and authenticator reset

## What a person sees
- `https://account.onesa.eu/delete-account` is public, so app stores and people who can't sign in can read it. Add `?product=pasofi` to show it in PasoFi's look, with PasoFi's support line.
- A product's "Delete account" link (`/account/closure`) opens that page, or goes straight into the flow when the person is already signed in.
- The flow is `/account/delete`:
  1. The person confirms it's them:
     - People with an authenticator enter a code. A recent password doesn't replace it.
     - Everyone else enters their password again, through `/confirm-sign-in` (Auth0 `prompt=login`, `max_age=0`). The password must have been entered during that flow; the confirmation lasts 5 minutes.
  2. One confirmation lists the apps that lose access, including requests still waiting and administrator or staff access.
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
- Each code works once, in place of a 6-digit code, on every Onesa code page: Account, staff tools, PasoFi Staff and Onesa Farmer.
- Creating new codes cancels all earlier ones.
- Wrong backup codes count toward the same lockout as wrong 6-digit codes.
- Identity stores only a keyed hash of each code (HMAC with a key derived from the authenticator key), so the database alone can't be used to guess them.
- The audit log records `backup-codes-created` (count and how many were replaced) and `backup-code-used` (how many are left). It never stores the codes.
- An administrator's authenticator reset, and finishing an account deletion, remove the codes.

## Lost authenticator
Under `/admin` → account → **Reset authenticator**, an Identity administrator can remove someone else's authenticator; you can't reset your own. Only do it after confirming who's asking, for example by calling a number you already have for them.

The reset signs them out everywhere. They set up a new authenticator at their next staff or administrator sign-in. The reset is recorded in the audit log as `authenticator-reset`.

## Still for the owner
- Whether to grant `delete:users` to the verification M2M client, which is a tenant change.

## What we keep, and for how long
The GDPR sets no fixed periods. It allows keeping only what a law requires (Art. 17(3)(b)) or what is needed for legal claims (Art. 17(3)(e)), and only as long as needed (Art. 5(1)(e)). The periods below come from German law, which Onesa UG follows. `/delete-account#what-we-keep` says the same.

- **Records a law requires, in the apps:** under German commercial and tax law, for example, books and annual accounts are kept 10 years, invoices and receipts 8 years, and business letters 6 years (§ 257 HGB, § 147 AO). Each app keeps only those, and uses them for nothing else.
- **Finished deletion requests in Identity:** the reference and dates, with no email address. They're removed 12 months after the deletion was finished.
- **The Identity audit log:** entries are removed 12 months after each entry.
  - `applyRetention` runs when Identity starts and every 6 hours.
  - It deletes the oldest entries and records the last one removed in `audit_checkpoint`, and the hash chain continues from there. A trigger lets entries go only once the checkpoint covers them and they're older than its cutoff. The checkpoint only moves forward and can't be deleted.
  - Each run that removes something records `apply-retention` in the audit log.
  - Some current state lives only in the log: shared registrations, product administrator requests and PasoFi staff access. Before removing anything, each run records again the latest such entry that would go (actor `retention`), so only superseded history is removed and nobody loses access or a pending request. Accounts being deleted, or already deleted, carry nothing forward.
- **Queued emails** are removed once sent, once given up, or after 7 days.

## Confirmation emails
When mail is on, Identity sends two emails:
- when someone asks to delete their account: the reference, the finish-by date, and "Didn't ask for this? Reply…";
- when an administrator finishes the deletion: sent to the old address just before it's removed.

Emails go through Resend's HTTP API (free plan) from the `mail.onesa.eu` domain, which Company Portal already verified. Identity uses its own Resend key, so either service's key can be revoked on its own.
- Each email waits in `mail_outbox` until Resend accepts it.
- Retries run after 1 min, 5 min, 30 min, 2 h and 6 h, with Resend's Idempotency-Key so a retry can't send twice.
- A rejected key (401 or 403), a timeout (408), a request still running (409) or a rate limit (429) is retried like an outage, so replacing the Resend key doesn't lose email.
- Any other refusal (4xx) is recorded as `mail-failed` and dropped. A sent email is recorded as `mail-sent` with Resend's receipt id, never with the address.

Mail is off until these are set (see `scripts/identity-mail-setup.sh`):
`IDENTITY_MAIL_PROVIDER=resend`, `RESEND_API_KEY_FILE`, `IDENTITY_MAIL_FROM` (for example `Onesa <account@mail.onesa.eu>`) and `IDENTITY_MAIL_REPLY_TO=info@onesa.eu`.
