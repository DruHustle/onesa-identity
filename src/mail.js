import { randomUUID } from "node:crypto";

// Transactional email through Resend's HTTP API (free plan), from the
// mail.onesa.eu domain the Portal already verified. Each email waits in
// mail_outbox until Resend accepts it; the row (and the address in it) is
// removed once sent or given up. Resend's Idempotency-Key makes a retry after
// a lost answer safe.
const retryAfter = [60000, 300000, 1800000, 7200000, 21600000];
// Refusals that can clear without changing the email: a rejected or rotated
// API key, a timeout, an idempotent request still running, or a rate limit.
const temporaryRefusals = new Set([401, 403, 408, 409, 429]);

export function createMailer(store, { apiKey, from, replyTo, endpoint = "https://api.resend.com/emails" }) {
  let running = false;
  return {
    queue({ account, kind, to, subject, text, html }) {
      const now = Date.now();
      store.run(`INSERT INTO mail_outbox(id,account_id,kind,recipient,subject,text,html,created_at,next_attempt_at)
        VALUES(?,?,?,?,?,?,?,?,?)`, randomUUID(), account ?? null, kind, to, subject, text, html, now, now);
    },
    async deliver(now = Date.now()) {
      if (running) return 0;
      running = true;
      let sent = 0;
      try {
        for (const mail of store.all("SELECT * FROM mail_outbox WHERE next_attempt_at<=? ORDER BY created_at LIMIT 20", now)) {
          let status = 0, receipt = null;
          try {
            const response = await fetch(endpoint, {
              method: "POST",
              redirect: "error",
              signal: AbortSignal.timeout(10000),
              headers: { authorization: "Bearer " + apiKey, "content-type": "application/json", "idempotency-key": mail.id },
              body: JSON.stringify({
                from, to: [mail.recipient], ...(replyTo ? { reply_to: replyTo } : {}),
                subject: mail.subject, text: mail.text, html: mail.html,
              }),
            });
            status = response.status;
            if (response.ok) receipt = (await response.json().catch(() => ({}))).id;
          } catch {
            status = 0;
          }
          store.atomic(() => {
            if (!store.one("SELECT 1 FROM mail_outbox WHERE id=?", mail.id)) return;
            if (status >= 200 && status < 300) {
              store.run("DELETE FROM mail_outbox WHERE id=?", mail.id);
              store.audit("mail", "mail-sent", mail.account_id, {
                kind: mail.kind, ...(typeof receipt === "string" && /^[\w-]{1,64}$/.test(receipt) ? { receipt } : {}),
              });
              sent++;
            } else if ((status >= 400 && status < 500 && !temporaryRefusals.has(status)) || mail.attempts >= retryAfter.length) {
              store.run("DELETE FROM mail_outbox WHERE id=?", mail.id);
              store.audit("mail", "mail-failed", mail.account_id, { kind: mail.kind, status });
            } else {
              store.run("UPDATE mail_outbox SET attempts=attempts+1,next_attempt_at=? WHERE id=?",
                now + retryAfter[mail.attempts], mail.id);
            }
          });
        }
      } finally {
        running = false;
      }
      return sent;
    },
  };
}
