import { createCipheriv, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { digest, secret } from "./store.js";

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const validity = 300000;
const limitWindow = 600000;
// One verified code lasts a working session on internal staff tools (owner
// decision 2026-12-09), matching Company Portal's own eight-hour cap.
export const staffFactorSession = 8 * 3600 * 1000;
export const validAuthSession = session =>
  typeof session === "string" && session.length >= 8 && session.length <= 512;
const sessionHash = session => digest("auth0-session:" + session);
// Trusted browsers (owner request 2026-12-14): after a code, someone may tick
// "Trust this browser". For 30 days that browser then completes an ordinary
// product sign-in without a code. The browser holds a random token in an
// HttpOnly cookie; only its hash is stored, bound to the account and to the
// authenticator it was created with. Step-ups and Account's own checks never
// use it. Everyone whose sign-in needs a code may trust a browser, platform
// administrators and PasoFi staff included (docs/admin-sessions.md).
export const trustedBrowserLifetime = 30 * 86400000;
export const trustedBrowsersPerAccount = 10;
// One cookie can hold the trust of a few accounts used in the same browser.
export const trustedBrowserTokensPerCookie = 4;
export const trustedBrowserTokens = value => String(value ?? "").split(".")
  .filter(token => /^[\w-]{43}$/.test(token)).slice(0, trustedBrowserTokensPerCookie);
const authenticatorBinding = ciphertext => digest("trusted-browser-authenticator:" + ciphertext);
// Backup codes: ten one-time codes for when the phone is lost. 10 characters
// from 32 letters and digits (no 0/O or 1/I) is 50 bits each. Only a keyed
// hash is stored, so the database alone can't be used to guess them.
export const backupCodeCount = 10;
const backupAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
export const backupCodeInput = code => {
  const plain = String(code ?? "").toUpperCase().replace(/[\s-]/g, "");
  return /^[A-HJ-NP-Z2-9]{10}$/.test(plain) ? plain : null;
};

function base32(key) {
  let output = "", bits = 0, value = 0;
  for (const byte of key) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += alphabet[(value >> bits) & 31];
    }
  }
  if (bits) output += alphabet[(value << (5 - bits)) & 31];
  return output;
}

export function authenticatorCode(key, counter) {
  const time = Buffer.alloc(8);
  time.writeBigUInt64BE(BigInt(counter));
  const hash = createHmac("sha1", key).update(time).digest();
  const offset = hash.at(-1) & 15;
  return String((hash.readUInt32BE(offset) & 0x7fffffff) % 1000000).padStart(6, "0");
}

export function accountAuthenticator(store, key) {
  const backupKey = createHmac("sha256", key).update("onesa-backup-codes").digest();
  const backupHash = (accountId, plain) =>
    createHmac("sha256", backupKey).update(accountId + ":" + plain).digest("base64url");
  // Spends one unused backup code; runs inside the caller's transaction.
  function spendBackupCode(accountId, plain) {
    const used = store.run("UPDATE account_backup_codes SET used_at=? WHERE id=? AND code_hash=? AND used_at IS NULL",
      Date.now(), accountId, backupHash(accountId, plain));
    if (!used.changes) return false;
    store.audit(accountId, "backup-code-used", accountId, { remaining: backupCodesLeft(accountId) });
    return true;
  }
  function backupCodesLeft(accountId) {
    return store.one("SELECT count(*) AS n FROM account_backup_codes WHERE id=? AND used_at IS NULL", accountId).n;
  }
  function seal(secretKey, accountId) {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(Buffer.from("onesa-account-authenticator:" + accountId));
    return Buffer.concat([iv, cipher.update(secretKey), cipher.final(), cipher.getAuthTag()]).toString("base64url");
  }
  function open(ciphertext, accountId) {
    const bytes = Buffer.from(ciphertext, "base64url");
    const cipher = createDecipheriv("aes-256-gcm", key, bytes.subarray(0, 12));
    cipher.setAAD(Buffer.from("onesa-account-authenticator:" + accountId));
    cipher.setAuthTag(bytes.subarray(-16));
    return Buffer.concat([cipher.update(bytes.subarray(12, -16)), cipher.final()]);
  }

  function load(token, sessionHash, accountId, now) {
    const flow = store.one(`SELECT f.hash,f.destination,f.enrollment,f.attempts,f.replacement,
      a.ciphertext,a.last_counter,l.failures AS total_failures
      FROM account_authenticator_flows f JOIN sessions s ON s.hash=f.session_hash
      LEFT JOIN account_authenticators a ON a.id=s.id
      LEFT JOIN account_authenticator_limits l ON l.id=s.id AND l.ends_at>?
      WHERE f.hash=? AND s.hash=? AND s.id=? AND f.expires>? AND s.expires>?`,
    now, digest(token), sessionHash, accountId, now, now);
    // A first setup ends once an authenticator exists, for example when another
    // browser finished its setup first. Only a flow started as a replacement,
    // which needs a fresh code from the current app, may change it.
    if (flow?.enrollment && Boolean(flow.ciphertext) !== (flow.replacement === 1)) return undefined;
    return flow;
  }
  function matchCode(ciphertext, accountId, previous, code, now) {
    if (!/^\d{6}$/.test(code)) return;
    const key = open(ciphertext, accountId);
    const current = Math.floor(now / 30000);
    return [current, current - 1, current + 1].find(counter => counter > (previous ?? -1) &&
      timingSafeEqual(Buffer.from(authenticatorCode(key, counter)), Buffer.from(code)));
  }
  function recordFailure(id, now) {
    store.run(`INSERT INTO account_authenticator_limits VALUES(?,?,1) ON CONFLICT(id) DO UPDATE SET
      failures=CASE WHEN ends_at>? THEN failures+1 ELSE 1 END,
      ends_at=CASE WHEN ends_at>? THEN ends_at ELSE excluded.ends_at END`, id, now + limitWindow, now, now);
  }
  function trustedToken(id, tokens, now) {
    const factor = store.one(`SELECT a.ciphertext FROM account_authenticators a
      JOIN accounts c ON c.id=a.id AND c.status='active' WHERE a.id=?`, id);
    if (!factor) return null;
    const binding = authenticatorBinding(factor.ciphertext);
    for (const token of trustedBrowserTokens(tokens)) {
      const row = store.one(`SELECT token_hash FROM trusted_browsers
        WHERE token_hash=? AND id=? AND expires>? AND created_at<=? AND authenticator_hash=?`,
      digest(token), id, now, now, binding);
      if (row) return row.token_hash;
    }
    return null;
  }
  return {
    enrolled(accountId) {
      return Boolean(store.one("SELECT 1 FROM account_authenticators WHERE id=?", accountId));
    },
    backupCodesLeft,
    // New codes replace every earlier one, used or not. They're shown once.
    createBackupCodes(accountId, now) {
      return store.atomic(() => {
        if (!store.one("SELECT 1 FROM account_authenticators WHERE id=?", accountId)) return null;
        const replaced = store.run("DELETE FROM account_backup_codes WHERE id=?", accountId).changes;
        const codes = Array.from({ length: backupCodeCount }, () =>
          Array.from(randomBytes(10), byte => backupAlphabet[byte % 32]).join(""));
        for (const plain of codes)
          store.run("INSERT INTO account_backup_codes VALUES(?,?,?,NULL)", accountId, backupHash(accountId, plain), now);
        store.audit(accountId, "backup-codes-created", accountId, { count: backupCodeCount, replaced });
        return codes.map(plain => plain.slice(0, 5) + "-" + plain.slice(5));
      });
    },
    start(sessionHash, accountId, destination, now) {
      const token = secret();
      const existing = store.one("SELECT 1 FROM account_authenticators WHERE id=?", accountId);
      const enrollment = existing ? null : seal(randomBytes(20), accountId);
      store.run("DELETE FROM account_authenticator_flows WHERE expires<=?", now);
      store.run("INSERT INTO account_authenticator_flows(hash,session_hash,destination,expires,enrollment) VALUES(?,?,?,?,?)",
        digest(token), sessionHash, destination, now + validity, enrollment);
      return token;
    },
    // Replacing the app: only after a fresh code from the current one (the
    // caller checks), a new key is set up. The current app keeps working until
    // a code from the new one is confirmed.
    startReplacement(sessionHash, accountId, destination, now) {
      if (!store.one("SELECT 1 FROM account_authenticators WHERE id=?", accountId)) return null;
      const token = secret();
      store.run("DELETE FROM account_authenticator_flows WHERE expires<=?", now);
      store.run("INSERT INTO account_authenticator_flows(hash,session_hash,destination,expires,enrollment,replacement) VALUES(?,?,?,?,?,1)",
        digest(token), sessionHash, destination, now + validity, seal(randomBytes(20), accountId));
      return token;
    },
    view(token, sessionHash, accountId, now) {
      const flow = load(token, sessionHash, accountId, now);
      if (!flow) return null;
      // Five wrong codes end this check; ten in ten minutes pause the account.
      return { locked: (flow.total_failures ?? 0) >= 10 ? "account" : flow.attempts >= 5 ? "flow" : null,
        setupKey: flow.enrollment ? base32(open(flow.enrollment, accountId)) : null,
        replacing: Boolean(flow.ciphertext && flow.enrollment) };
    },
    verify(token, sessionHash, accountId, code, now) {
      return store.atomic(() => {
        const flow = load(token, sessionHash, accountId, now);
        if (!flow) return { status: "expired" };
        if (flow.attempts >= 5 || (flow.total_failures ?? 0) >= 10) return { status: "limited" };
        // A new key is confirmed only with a code from it, never a backup code.
        const backup = flow.ciphertext && !flow.enrollment ? backupCodeInput(code) : null;
        if (!backup && !/^\d{6}$/.test(code)) return { status: "invalid" };
        const approved = backup ? (spendBackupCode(accountId, backup) ? "backup" : undefined)
          : flow.enrollment ? matchCode(flow.enrollment, accountId, null, code, now)
          : matchCode(flow.ciphertext, accountId, flow.last_counter, code, now);
        if (approved === undefined) {
          store.run("UPDATE account_authenticator_flows SET attempts=attempts+1 WHERE hash=?", flow.hash);
          recordFailure(accountId, now);
          return { status: "invalid" };
        }
        if (approved === "backup") { /* the code is spent; the app's counter is unchanged */ }
        else if (flow.ciphertext && flow.enrollment) {
          store.run("UPDATE account_authenticators SET ciphertext=?,last_counter=?,enrolled_at=? WHERE id=?",
            flow.enrollment, approved, now, accountId);
          store.audit(accountId, "authenticator-replaced", accountId, {});
        }
        else if (flow.ciphertext)
          store.run("UPDATE account_authenticators SET last_counter=? WHERE id=?", approved, accountId);
        else {
          store.run("INSERT INTO account_authenticators VALUES(?,?,?,?)", accountId, flow.enrollment, approved, now);
          store.audit(accountId, "authenticator-enrolled", accountId, {});
        }
        store.run("DELETE FROM account_authenticator_limits WHERE id=?", accountId);
        const session = secret();
        store.run("DELETE FROM sessions WHERE hash=?", sessionHash);
        store.run("INSERT INTO sessions VALUES(?,?,?,?,?)", digest(session), accountId, secret(), now + 1800000, now);
        return { status: "verified", destination: flow.destination, session };
      });
    },
    startPasoFi(id, client, audience, now, continuation, allowEnrollment, context = {}) {
      const ticket = secret();
      const mode = continuation === "state" ? "state" : "receipt";
      const enrollment = mode === "state" && allowEnrollment === true &&
        !store.one("SELECT 1 FROM account_authenticators WHERE id=?", id) ? seal(randomBytes(20), id) : null;
      store.run("DELETE FROM pasofi_authenticator_flows WHERE expires<=?", now);
      store.run(`INSERT INTO pasofi_authenticator_flows(ticket_hash,id,client,audience,expires,continuation,enrollment,product,purpose,nonce,trust_eligible,browser_bound)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, digest(ticket), id, client, audience, now + validity, mode, enrollment,
      context.product ?? null, context.purpose ?? null, context.nonce ?? null, context.trust === true ? 1 : 0,
      mode === "state" && context.bindBrowser === true ? 1 : 0);
      return ticket;
    },
    bindPasoFi(ticket, state, now) {
      const browser = secret();
      const updated = store.run(`UPDATE pasofi_authenticator_flows SET browser_hash=?,state=?,csrf=?
        WHERE ticket_hash=? AND expires>? AND browser_hash IS NULL
          AND NOT EXISTS (SELECT 1 FROM pasofi_authenticator_flows WHERE state=? AND expires>?)`,
      digest(browser), state, secret(), digest(ticket), now, state, now);
      return updated.changes ? browser : null;
    },
    showPasoFi(browser, now) {
      const flow = store.one(`SELECT f.id,f.csrf,a.email,f.audience,f.product,f.purpose,f.continuation,f.enrollment,f.trust_eligible,
          p.ciphertext IS NOT NULL AS enrolled
        FROM pasofi_authenticator_flows f JOIN accounts a ON a.id=f.id AND a.status='active'
        LEFT JOIN account_authenticators p ON p.id=f.id
        WHERE f.browser_hash=? AND f.expires>? AND f.verified_at IS NULL`, digest(browser), now);
      return flow && { csrf: flow.csrf, email: flow.email, audience: flow.audience, product: flow.product, purpose: flow.purpose,
        enrolled: flow.enrolled, continuation: flow.continuation,
        // Only an ordinary sign-in with an authenticator already set up.
        trustEligible: flow.trust_eligible === 1 && Boolean(flow.enrolled) && flow.purpose === null,
        setupKey: !flow.enrolled && flow.enrollment ? base32(open(flow.enrollment, flow.id)) : null };
    },
    verifyPasoFi(browser, code, now) {
      return store.atomic(() => {
        const flow = store.one(`SELECT f.id,f.state,f.product,f.purpose,f.continuation,f.enrollment,f.attempts,f.trust_eligible,f.browser_bound,
          p.ciphertext,p.last_counter,l.failures
          FROM pasofi_authenticator_flows f LEFT JOIN account_authenticators p ON p.id=f.id
          JOIN accounts a ON a.id=f.id AND a.status='active'
          LEFT JOIN account_authenticator_limits l ON l.id=f.id AND l.ends_at>?
          WHERE f.browser_hash=? AND f.expires>? AND f.verified_at IS NULL`, now, digest(browser), now);
        if (!flow || (!flow.ciphertext && !flow.enrollment)) return {status:"expired"};
        if (flow.attempts >= 5 || (flow.failures ?? 0) >= 10)
          return {status:"limited", wait: (flow.failures ?? 0) >= 10};
        const backup = flow.ciphertext ? backupCodeInput(code) : null;
        if (!backup && !/^\d{6}$/.test(code)) return {status:"invalid"};
        const approved = backup ? (spendBackupCode(flow.id, backup) ? "backup" : undefined)
          : matchCode(flow.ciphertext ?? flow.enrollment, flow.id, flow.last_counter, code, now);
        if (approved === undefined) {
          store.run("UPDATE pasofi_authenticator_flows SET attempts=attempts+1 WHERE browser_hash=?", digest(browser));
          recordFailure(flow.id, now);
          return {status:"invalid"};
        }
        const receipt = flow.continuation === "receipt" ? secret() : null;
        const browserReceipt = flow.browser_bound === 1 ? secret() : null;
        if (approved === "backup") { /* the code is spent; the app's counter is unchanged */ }
        else if (flow.ciphertext)
          store.run("UPDATE account_authenticators SET last_counter=? WHERE id=?", approved, flow.id);
        else {
          store.run("INSERT INTO account_authenticators VALUES(?,?,?,?)", flow.id, flow.enrollment, approved, now);
          store.audit(flow.id, "authenticator-enrolled", flow.id, { product: flow.product ?? "pasofi" });
        }
        store.run("DELETE FROM account_authenticator_limits WHERE id=?", flow.id);
        store.run("UPDATE pasofi_authenticator_flows SET verified_at=?,receipt_hash=?,enrollment=NULL WHERE browser_hash=?",
          now, receipt || browserReceipt ? digest(receipt ?? browserReceipt) : null, digest(browser));
        // A browser can be trusted after a code from the app already set up,
        // never after a first setup or a backup code (a lost phone).
        const trustable = flow.trust_eligible === 1 && flow.purpose === null &&
          Boolean(flow.ciphertext) && approved !== "backup";
        return {status:"verified",state:flow.state,receipt,browserReceipt,trustable,id:flow.id};
      });
    },
    // A new trusted browser for this account and its current authenticator.
    // Returns the cookie token, or null without an authenticator.
    trustBrowser(id, label, now) {
      return store.atomic(() => {
        const factor = store.one("SELECT ciphertext FROM account_authenticators WHERE id=?", id);
        if (!factor) return null;
        const token = secret();
        store.run("DELETE FROM trusted_browsers WHERE expires<=?", now);
        store.run(`INSERT INTO trusted_browsers(token_hash,ref,id,authenticator_hash,label,created_at,expires)
          VALUES(?,?,?,?,?,?,?)`, digest(token), randomBytes(12).toString("base64url"), id,
        authenticatorBinding(factor.ciphertext), String(label).slice(0, 80), now, now + trustedBrowserLifetime);
        // Keep the newest few; an older one is forgotten.
        store.run(`DELETE FROM trusted_browsers WHERE id=? AND token_hash NOT IN
          (SELECT token_hash FROM trusted_browsers WHERE id=? ORDER BY created_at DESC, rowid DESC LIMIT ?)`,
        id, id, trustedBrowsersPerAccount);
        store.audit(id, "trusted-browser-added", id, { label: String(label).slice(0, 80), days: trustedBrowserLifetime / 86400000 });
        return token;
      });
    },
    // The hash of the trusted-browser token this browser holds for the
    // account, while it is unexpired and its authenticator is unchanged.
    trustedBrowser: trustedToken,
    // Completes an ordinary sign-in in a trusted browser without a code. The
    // verification time is now, the moment the trusted browser was checked.
    completeTrusted(browser, tokens, now) {
      return store.atomic(() => {
        const flow = store.one(`SELECT f.id,f.state,f.trust_eligible,f.purpose,f.continuation,f.browser_bound FROM pasofi_authenticator_flows f
          JOIN accounts a ON a.id=f.id AND a.status='active'
          JOIN account_authenticators p ON p.id=f.id
          WHERE f.browser_hash=? AND f.expires>? AND f.verified_at IS NULL`, digest(browser), now);
        if (!flow || flow.trust_eligible !== 1 || flow.purpose !== null || flow.continuation !== "state") return null;
        const trusted = trustedToken(flow.id, tokens, now);
        if (!trusted) return null;
        store.run("UPDATE trusted_browsers SET last_used_at=? WHERE token_hash=?", now, trusted);
        const browserReceipt = flow.browser_bound === 1 ? secret() : null;
        store.run("UPDATE pasofi_authenticator_flows SET verified_at=?,receipt_hash=?,enrollment=NULL,trusted_by=? WHERE browser_hash=?",
          now, browserReceipt ? digest(browserReceipt) : null, trusted, digest(browser));
        return { state: flow.state, browserReceipt };
      });
    },
    trustedBrowsers(id, now) {
      return store.all(`SELECT token_hash,ref,label,created_at,expires,last_used_at FROM trusted_browsers
        WHERE id=? AND expires>? ORDER BY created_at DESC`, id, now);
    },
    // Removing trust needs no code: it only takes access away. The codes
    // remembered for this person go too, because the removed browser may hold
    // a sign-in that still counts on one, and so does a code step that is
    // verified but not yet finished.
    removeTrustedBrowser(id, ref) {
      return store.atomic(() => {
        const removed = store.one("DELETE FROM trusted_browsers WHERE id=? AND ref=? RETURNING token_hash,label", id, String(ref ?? ""));
        if (removed) {
          store.run("DELETE FROM staff_factor_sessions WHERE id=?", id);
          store.run("DELETE FROM pasofi_authenticator_flows WHERE id=? AND verified_at IS NOT NULL", id);
          store.audit(id, "trusted-browser-removed", id, { label: removed.label });
        }
        return removed?.token_hash ?? null;
      });
    },
    // A password changed in Auth0 after a browser was trusted ends that trust.
    forgetTrustBefore(id, changedAt) {
      if (!Number.isSafeInteger(changedAt) || changedAt <= 0) return 0;
      return store.atomic(() => {
        const removed = store.run("DELETE FROM trusted_browsers WHERE id=? AND created_at<?", id, changedAt).changes;
        // Codes from before then stop counting too. Auth0 has ended the browser
        // sessions they were entered in, but a staff tool's own session goes on.
        store.run("DELETE FROM staff_factor_sessions WHERE id=? AND verified_at<?", id, changedAt);
        if (removed) store.audit(id, "trusted-browsers-removed", id, { reason: "password-changed", count: removed });
        return removed;
      });
    },
    // Bound to the person and to the Auth0 session of the browser that entered
    // the code: another device, or a new sign-in after sign-out, has another
    // session and must enter its own code. A sign-in with a name of its own is
    // remembered under that too. Nothing writes such a row again, so once it is
    // gone, a later code in the same browser does not bring the sign-in back.
    rememberStaffFactor(id, session, verifiedAt, now) {
      if (!validAuthSession(session) || !Number.isSafeInteger(verifiedAt) || verifiedAt > now) return;
      store.run("DELETE FROM staff_factor_sessions WHERE verified_at<=?", now - staffFactorSession);
      store.run(`INSERT INTO staff_factor_sessions VALUES(?,?,?)
        ON CONFLICT(session_hash) DO UPDATE SET id=excluded.id, verified_at=excluded.verified_at`,
      sessionHash(session), id, verifiedAt);
    },
    staffFactor(id, session, now) {
      if (!validAuthSession(session)) return undefined;
      return store.one(`SELECT verified_at FROM staff_factor_sessions
        WHERE session_hash=? AND id=? AND verified_at>? AND verified_at<=?`,
      sessionHash(session), id, now - staffFactorSession, now)?.verified_at;
    },
    // A staff tool's own name for a sign-in that has just finished, under which
    // that sign-in's code keeps counting for its eight hours. The code is the one
    // remembered in the second the signed token gives. A name is written once.
    nameStaffSession(id, name, factorTime, now) {
      if (!validAuthSession(name) || !Number.isSafeInteger(factorTime)) return undefined;
      return store.atomic(() => {
        const verifiedAt = store.one(`SELECT max(verified_at) AS at FROM staff_factor_sessions
          WHERE id=? AND verified_at>=? AND verified_at<? AND verified_at>? AND verified_at<=?`,
        id, factorTime * 1000, (factorTime + 1) * 1000, now - staffFactorSession, now)?.at;
        return verifiedAt && store.run("INSERT INTO staff_factor_sessions VALUES(?,?,?) ON CONFLICT(session_hash) DO NOTHING",
          sessionHash(name), id, verifiedAt).changes === 1 ? verifiedAt : undefined;
      });
    },
    staffSession(name, now) {
      if (!validAuthSession(name)) return undefined;
      return store.one(`SELECT id,verified_at FROM staff_factor_sessions
        WHERE session_hash=? AND verified_at>? AND verified_at<=?`, sessionHash(name), now - staffFactorSession, now);
    },
    // A bound flow finishes only with the receipt that the browser took back
    // from the code step. Whoever started the sign-in in another browser never
    // sees it. A refused try leaves the flow open for the right browser.
    finishPasoFi(id, client, audience, state, receipt, now, context = {}) {
      const receiptHash = receipt ? digest(receipt) : null;
      const browserHash = context.browserReceipt ? digest(context.browserReceipt) : null;
      return store.one(`DELETE FROM pasofi_authenticator_flows WHERE id=? AND client=? AND audience=?
        AND state=? AND ((continuation='state' AND ? IS NULL AND (browser_bound=0 OR receipt_hash=?))
          OR (continuation='receipt' AND receipt_hash=?))
        AND purpose IS ? AND nonce IS ? AND verified_at>? AND expires>? RETURNING verified_at`,
      id, client, audience, state, receiptHash, browserHash, receiptHash, context.purpose ?? null, context.nonce ?? null, now-validity, now);
    },
  };
}
