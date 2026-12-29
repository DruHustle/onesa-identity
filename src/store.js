import { statSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { createHash, randomBytes, randomUUID } from "node:crypto";

export const products = {
  identity: ["administrator"],
  security: ["viewer", "analyst", "administrator", "owner"],
  portal: ["owner", "administrator", "editor", "business", "hr", "viewer"],
  "internal-documents": ["viewer", "editor", "administrator"],
  "engineering-documents": ["viewer", "editor", "administrator"],
  farmer: ["user", "administrator"],
  logistics: ["user", "administrator"],
  factory: ["user", "administrator"],
  ai: ["user", "administrator"],
  drone: ["viewer", "operator", "administrator"],
  robot: ["viewer", "operator", "administrator"],
  mobile: [
    "administrator",
    "operations",
    "support",
    "finance",
    "agent",
    "auditor",
    "customer",
  ],
  pasofi: ["customer", "agent", "support", "administrator"],
};
// Self-service requests use the lowest product role. Administrators assign operational roles.
export const accountProducts = new Map([
  ["portal", { name: "Company Portal", role: "viewer" }],
  ["internal-documents", { name: "Internal Documents", role: "viewer" }],
  ["security", { name: "Onesa Security", role: "viewer" }],
  ["factory", { name: "Onesa Factory", role: "user" }],
  ["logistics", { name: "Onesa Logistics", role: "user" }],
  ["farmer", { name: "Onesa Farmer", role: "user" }],
  ["ai", { name: "Onesa AI", role: "user" }],
  ["drone", { name: "Onesa Drone", role: "viewer" }],
  ["robot", { name: "Onesa Robot", role: "viewer" }],
  ["mobile", { name: "Onesa Mobile", role: "customer" }],
  ["pasofi", { name: "PasoFi", role: "customer" }],
]);
// Staff tools and Identity governance require their own explicit grants.
export const sharedProducts = new Set(["factory", "logistics", "farmer", "ai", "drone", "robot", "mobile", "pasofi"]);
export const configurableAdminRoles = new Set(["factory", "logistics", "farmer"]);
// Onesa's own staff tools. Every sign-in to them is a staff sign-in.
export const internalProducts = new Set(["portal", "internal-documents", "engineering-documents", "security"]);
// Products that may share one API audience. Customer-facing products never
// share, except PasoFi and Mobile: the owner decided on 2026-12-09 that PasoFi
// is a future Mobile product. Every token still names exactly one product.
export const audienceGroups = [internalProducts, new Set(["pasofi", "mobile"])];
export const platformGrant = "platform";
// Every role a stored grant can name: a product's own roles, or the platform
// administrator role, which spans products and so isn't listed in `products`.
export const knownGrant = ({ product, role }) => product === platformGrant ? role === "administrator"
  : Object.hasOwn(products, product) && products[product].includes(role);

// The immutable account journal is already backed up and replayed with each stable identity.
// A later decision replaces that tier's earlier state. A declined or removed request cannot
// silently reopen through another registration or login.
export function registrations(db, id) {
  const rows = db.prepare("SELECT detail FROM audit WHERE target=? AND action='shared-registration' ORDER BY seq").all(id);
  const result = new Map();
  for (const row of rows) {
    const { tier, status } = JSON.parse(row.detail);
    if (status === "deleted") result.delete(tier);
    else result.set(tier, status);
  }
  return result;
}
export function productAdministratorRequests(db, id) {
  const rows = db.prepare(
    "SELECT detail FROM audit WHERE target=? AND action='product-administrator-request' ORDER BY seq",
  ).all(id);
  const requests = new Map();
  for (const row of rows) {
    const { product, status } = JSON.parse(row.detail);
    if (status === "deleted") requests.delete(product);
    else requests.set(product, status);
  }
  return requests;
}
export function sharedRole(product, tiers, adminRoleEnabled) {
  if (product === "portal") return tiers.get("admin") === "active" ? "administrator" : null;
  if (!sharedProducts.has(product)) return null;
  if (tiers.get("admin") === "active") {
    const elevated = !configurableAdminRoles.has(product) || adminRoleEnabled;
    return elevated ? "administrator" : accountProducts.get(product).role;
  }
  return tiers.get("user") === "active" ? accountProducts.get(product).role : null;
}

export const uuid = (value) =>
  typeof value === "string" &&
  /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(value);
export const secret = () => randomBytes(32).toString("base64url");
export const digest = (value) =>
  createHash("sha256").update(value).digest("hex");
const auditHash = (previous, row) =>
  digest(JSON.stringify([
    previous,
    row.seq,
    row.at,
    row.actor,
    row.action,
    row.target,
    row.detail,
  ]));
// Retention (GDPR Art. 5(1)(e), storage limitation): security history and
// finished deletion records stay for 12 months after the event, then go.
export const retentionCutoff = now => {
  const day = new Date(now);
  return Date.UTC(day.getUTCFullYear() - 1, day.getUTCMonth(), day.getUTCDate());
};
export const mailKeepFor = 7 * 86400000;
export class Rejected extends Error {}
const check = (condition, message) => {
  if (!condition) throw new Rejected(message);
};

export function openStore(path, { existingOnly = false } = {}) {
  const mounted = existingOnly ? statSync(path, { bigint: true }) : null;
  const uri = existingOnly ? pathToFileURL(path) : null;
  if (uri) uri.searchParams.set("mode", "rw");
  const db = new DatabaseSync(uri ? uri.href : path);
  function currentFile() {
    if (!mounted) return true;
    const current = statSync(path, { bigint: true, throwIfNoEntry: false });
    return current?.dev === mounted.dev && current.ino === mounted.ino;
  }
  if (existingOnly) {
    try {
      const tables = db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE type='table' AND name IN ('accounts','links','grants','audit')").get();
      if (!currentFile() || tables.n !== 4) throw Error("Expected an existing Onesa Identity policy store");
    } catch (error) {
      db.close();
      throw error;
    }
  }
  db.exec(`PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
    CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY, email TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('pending','active','suspended','rejected')),
      revision INTEGER NOT NULL DEFAULT 1);
    CREATE INDEX IF NOT EXISTS accounts_email ON accounts(email COLLATE NOCASE);
    CREATE TABLE IF NOT EXISTS links(issuer TEXT NOT NULL, subject TEXT NOT NULL, id TEXT NOT NULL REFERENCES accounts,
      evidence TEXT NOT NULL, PRIMARY KEY(issuer,subject), UNIQUE(issuer,id));
    CREATE TABLE IF NOT EXISTS grants(id TEXT NOT NULL REFERENCES accounts, product TEXT NOT NULL, role TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('pending','active','revoked','rejected')), PRIMARY KEY(id,product));
    CREATE TABLE IF NOT EXISTS product_administrators(
      id TEXT NOT NULL REFERENCES accounts,
      product TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('active','revoked')),
      revision INTEGER NOT NULL DEFAULT 1,
      PRIMARY KEY(id,product)
    );
    CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT, detail TEXT NOT NULL);
    -- Where pruned audit history ends. The hash chain continues from here,
    -- and only entries at or before it, older than its cutoff, may go.
    CREATE TABLE IF NOT EXISTS audit_checkpoint(
      id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL, entry_hash TEXT NOT NULL,
      cutoff INTEGER NOT NULL, pruned_at INTEGER NOT NULL
    );
    -- Emails waiting to go out. A row is removed once sent or given up, and
    -- after a week at most, so addresses don't linger here.
    CREATE TABLE IF NOT EXISTS mail_outbox(
      id TEXT PRIMARY KEY, account_id TEXT, kind TEXT NOT NULL, recipient TEXT NOT NULL,
      subject TEXT NOT NULL, text TEXT NOT NULL, html TEXT NOT NULL,
      created_at INTEGER NOT NULL, next_attempt_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS invites(hash TEXT PRIMARY KEY, email TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS challenges(hash TEXT PRIMARY KEY, state TEXT NOT NULL, nonce TEXT NOT NULL, verifier TEXT NOT NULL, destination TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS registration_resumes(hash TEXT NOT NULL, state TEXT PRIMARY KEY, destination TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS registration_resume_browser ON registration_resumes(hash);
    CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, id TEXT NOT NULL REFERENCES accounts, csrf TEXT NOT NULL, expires INTEGER NOT NULL, mfa_at INTEGER NOT NULL);
    -- A password entered again in this browser session (for example before
    -- deleting the account), for people without an authenticator.
    CREATE TABLE IF NOT EXISTS recent_sign_ins(
      session_hash TEXT PRIMARY KEY REFERENCES sessions ON DELETE CASCADE,
      signed_in_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS account_authenticators(
      id TEXT PRIMARY KEY REFERENCES accounts ON DELETE CASCADE,
      ciphertext TEXT NOT NULL, last_counter INTEGER NOT NULL, enrolled_at INTEGER NOT NULL
    );
    -- One-time backup codes, stored as keyed hashes (see authenticator.js).
    CREATE TABLE IF NOT EXISTS account_backup_codes(
      id TEXT NOT NULL REFERENCES accounts ON DELETE CASCADE,
      code_hash TEXT NOT NULL, created_at INTEGER NOT NULL, used_at INTEGER,
      PRIMARY KEY(id, code_hash)
    );
    CREATE TABLE IF NOT EXISTS account_authenticator_flows(
      hash TEXT PRIMARY KEY,
      session_hash TEXT NOT NULL REFERENCES sessions ON DELETE CASCADE,
      destination TEXT NOT NULL, expires INTEGER NOT NULL,
      enrollment TEXT, attempts INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS account_authenticator_flow_expiry ON account_authenticator_flows(expires);
    CREATE TABLE IF NOT EXISTS account_authenticator_limits(
      id TEXT PRIMARY KEY REFERENCES accounts ON DELETE CASCADE,
      ends_at INTEGER NOT NULL, failures INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS pasofi_authenticator_flows(
      ticket_hash TEXT PRIMARY KEY,
      id TEXT NOT NULL REFERENCES accounts ON DELETE CASCADE,
      client TEXT NOT NULL, audience TEXT NOT NULL, expires INTEGER NOT NULL,
      browser_hash TEXT UNIQUE, state TEXT, csrf TEXT,
      attempts INTEGER NOT NULL DEFAULT 0, verified_at INTEGER,
      receipt_hash TEXT UNIQUE,
      continuation TEXT NOT NULL DEFAULT 'receipt' CHECK(continuation IN ('receipt','state')),
      enrollment TEXT,
      product TEXT, purpose TEXT, nonce TEXT
    );
    CREATE INDEX IF NOT EXISTS pasofi_authenticator_flow_expiry ON pasofi_authenticator_flows(expires);
    -- An internal staff tool's authenticator code, remembered for one Auth0
    -- browser session (hashed id) so later sign-ins there reuse its real time.
    CREATE TABLE IF NOT EXISTS staff_factor_sessions(
      session_hash TEXT PRIMARY KEY,
      id TEXT NOT NULL REFERENCES accounts ON DELETE CASCADE,
      verified_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS staff_factor_session_age ON staff_factor_sessions(verified_at);
    -- A browser someone chose to trust after entering an authenticator code at
    -- a product sign-in (see authenticator.js). Only the hash of the cookie's
    -- random token is kept, bound to the account and its authenticator.
    CREATE TABLE IF NOT EXISTS trusted_browsers(
      token_hash TEXT PRIMARY KEY,
      ref TEXT NOT NULL UNIQUE,
      id TEXT NOT NULL REFERENCES accounts ON DELETE CASCADE,
      authenticator_hash TEXT NOT NULL,
      label TEXT NOT NULL,
      created_at INTEGER NOT NULL, expires INTEGER NOT NULL, last_used_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS trusted_browsers_account ON trusted_browsers(id);
    CREATE TABLE IF NOT EXISTS recovery_limit(id TEXT PRIMARY KEY REFERENCES accounts, next INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS verification_email_limit(subject_hash TEXT PRIMARY KEY, next INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS account_deletion_requests(
      id TEXT PRIMARY KEY REFERENCES accounts, requested_at INTEGER NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('requested','reconciled'))
    );
    CREATE TABLE IF NOT EXISTS account_deletion_outbox(
      id TEXT NOT NULL REFERENCES accounts, target TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('pending','completed','failed')),
      receipt TEXT, updated_at INTEGER NOT NULL,
      PRIMARY KEY(id,target)
    );
    CREATE TABLE IF NOT EXISTS imports(snapshot TEXT PRIMARY KEY, digest TEXT NOT NULL, watermark INTEGER NOT NULL); `);
  const one = (q, ...a) => db.prepare(q).get(...a);
  const all = (q, ...a) => db.prepare(q).all(...a);
  const run = (q, ...a) => db.prepare(q).run(...a);

  atomic(() => {
    const columns = new Set(all("PRAGMA table_info(pasofi_authenticator_flows)").map(row => row.name));
    if (!columns.has("continuation"))
      db.exec("ALTER TABLE pasofi_authenticator_flows ADD COLUMN continuation TEXT NOT NULL DEFAULT 'receipt' CHECK(continuation IN ('receipt','state'))");
    if (!columns.has("enrollment"))
      db.exec("ALTER TABLE pasofi_authenticator_flows ADD COLUMN enrollment TEXT");
    for (const column of ["product", "purpose", "nonce", "trusted_by"])
      if (!columns.has(column)) db.exec("ALTER TABLE pasofi_authenticator_flows ADD COLUMN " + column + " TEXT");
    if (!columns.has("trust_eligible"))
      db.exec("ALTER TABLE pasofi_authenticator_flows ADD COLUMN trust_eligible INTEGER NOT NULL DEFAULT 0");
    // Set only on a flow whose Action hands back the browser's one-time receipt.
    if (!columns.has("browser_bound"))
      db.exec("ALTER TABLE pasofi_authenticator_flows ADD COLUMN browser_bound INTEGER NOT NULL DEFAULT 0");
    // Set only on a flow started to replace an authenticator, after a fresh code.
    if (!all("PRAGMA table_info(account_authenticator_flows)").some(row => row.name === "replacement"))
      db.exec("ALTER TABLE account_authenticator_flows ADD COLUMN replacement INTEGER NOT NULL DEFAULT 0");
    const deletion = new Set(all("PRAGMA table_info(account_deletion_requests)").map(row => row.name));
    for (const column of ["reference", "method"])
      if (!deletion.has(column)) db.exec("ALTER TABLE account_deletion_requests ADD COLUMN " + column + " TEXT");
    if (!deletion.has("completed_at")) db.exec("ALTER TABLE account_deletion_requests ADD COLUMN completed_at INTEGER");
  });

  // Upgrade existing audit tables atomically. A partially present chain is
  // rejected rather than silently re-hashed, which could conceal tampering.
  const auditColumns = new Set(all("PRAGMA table_info(audit)").map((row) => row.name));
  const hasPreviousHash = auditColumns.has("prev_hash");
  const hasEntryHash = auditColumns.has("entry_hash");
  if (hasPreviousHash !== hasEntryHash)
    throw Error("Incomplete Identity audit-chain schema");
  if (!hasPreviousHash) {
    db.exec("BEGIN IMMEDIATE");
    try {
      db.exec(
        "ALTER TABLE audit ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''; " +
        "ALTER TABLE audit ADD COLUMN entry_hash TEXT NOT NULL DEFAULT '';",
      );
      let previous = "";
      for (const row of all(
        "SELECT seq,at,actor,action,target,detail FROM audit ORDER BY seq",
      )) {
        const entryHash = auditHash(previous, row);
        run(
          "UPDATE audit SET prev_hash=?,entry_hash=? WHERE seq=?",
          previous,
          entryHash,
          row.seq,
        );
        previous = entryHash;
      }
      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }

  // The newest entry, or the checkpoint when every older entry was pruned.
  const chainHead = () => one("SELECT seq,entry_hash FROM audit ORDER BY seq DESC LIMIT 1") ??
    one("SELECT seq,entry_hash FROM audit_checkpoint WHERE id=1");
  function verifyAuditChain() {
    let previous = one("SELECT entry_hash FROM audit_checkpoint WHERE id=1")?.entry_hash ?? "";
    const rows = all(
      "SELECT seq,at,actor,action,target,detail,prev_hash,entry_hash FROM audit ORDER BY seq",
    );
    for (const row of rows) {
      const expected = auditHash(previous, row);
      if (row.prev_hash !== previous || row.entry_hash !== expected)
        throw Error("Identity audit integrity failure at sequence " + row.seq);
      previous = row.entry_hash;
    }
    return { entries: rows.length, head: previous };
  }

  // Verify the source chain in a recovery bundle, then re-chain events onto
  // the restored database's baseline rather than copying incompatible hashes.
  function verifyAuditEvents(events, initialHash) {
    if (!Array.isArray(events) || typeof initialHash !== "string")
      throw Error("Invalid recovery audit chain");
    let previous = initialHash;
    for (const row of events) {
      const expected = auditHash(previous, row);
      if (row.prev_hash !== previous || row.entry_hash !== expected)
        throw Error("Recovery audit chain integrity failure at sequence " + row.seq);
      previous = row.entry_hash;
    }
    return { entries: events.length, head: previous };
  }

  function appendAuditEvent(row) {
    const previousRow = chainHead();
    const seq = (previousRow?.seq ?? 0) + 1;
    if (row.seq !== seq) throw Error("Recovery audit sequence mismatch");
    const previous = previousRow?.entry_hash ?? "";
    const entryHash = auditHash(previous, row);
    return run(
      "INSERT INTO audit(seq,at,actor,action,target,detail,prev_hash,entry_hash) VALUES(?,?,?,?,?,?,?,?)",
      row.seq, row.at, row.actor, row.action, row.target, row.detail, previous, entryHash,
    );
  }

  db.exec(`
    CREATE TRIGGER IF NOT EXISTS audit_append_only_update
      BEFORE UPDATE ON audit
      BEGIN SELECT RAISE(ABORT, 'Identity audit log is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS audit_checkpoint_forward
      BEFORE UPDATE ON audit_checkpoint WHEN NEW.seq <= OLD.seq OR NEW.cutoff < OLD.cutoff
      BEGIN SELECT RAISE(ABORT, 'Identity audit checkpoint only moves forward'); END;
    CREATE TRIGGER IF NOT EXISTS audit_checkpoint_kept
      BEFORE DELETE ON audit_checkpoint
      BEGIN SELECT RAISE(ABORT, 'Identity audit checkpoint is kept'); END;
  `);
  // Entries may only go once the checkpoint covers them and they're older
  // than its cutoff (see applyRetention). Replaces the earlier delete-nothing
  // trigger in one transaction.
  db.exec("BEGIN IMMEDIATE");
  try {
    db.exec(`
      DROP TRIGGER IF EXISTS audit_append_only_delete;
      CREATE TRIGGER audit_append_only_delete
        BEFORE DELETE ON audit
        WHEN OLD.seq > COALESCE((SELECT seq FROM audit_checkpoint WHERE id=1), 0)
          OR OLD.at >= COALESCE((SELECT cutoff FROM audit_checkpoint WHERE id=1), 0)
        BEGIN SELECT RAISE(ABORT, 'Identity audit log is append-only'); END;
    `);
    db.exec("COMMIT");
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
  // Trust in a browser, an authenticator code remembered for a sign-in, and a
  // code step that is verified but not yet finished, end whenever the account's
  // access or authenticator changes, whichever code path makes the change: the
  // authenticator is replaced or removed, the account stops being active, a
  // role or grant is reduced or removed, a refusal is recorded over a role that
  // came from a registration, or a registration or staff request is revoked or
  // rejected. Retention's carried-forward entries change nothing. A
  // step without a code yet stays: it needs the current authenticator or a
  // browser that is still trusted. An earlier version of this service works
  // with these triggers in place: it only finds fewer rows.
  for (const [table, only] of [["trusted_browsers", ""], ["staff_factor_sessions", ""],
    ["pasofi_authenticator_flows", " AND verified_at IS NOT NULL"]]) db.exec(`
    CREATE TRIGGER IF NOT EXISTS ${table}_authenticator_replaced
      AFTER UPDATE OF ciphertext ON account_authenticators WHEN NEW.ciphertext IS NOT OLD.ciphertext
      BEGIN DELETE FROM ${table} WHERE id=NEW.id${only}; END;
    CREATE TRIGGER IF NOT EXISTS ${table}_authenticator_removed
      AFTER DELETE ON account_authenticators
      BEGIN DELETE FROM ${table} WHERE id=OLD.id${only}; END;
    CREATE TRIGGER IF NOT EXISTS ${table}_account_inactive
      AFTER UPDATE OF status ON accounts WHEN NEW.status<>'active'
      BEGIN DELETE FROM ${table} WHERE id=NEW.id${only}; END;
    CREATE TRIGGER IF NOT EXISTS ${table}_grant_reduced
      AFTER UPDATE OF role,status ON grants WHEN OLD.status='active' AND (NEW.status<>'active' OR NEW.role<>OLD.role)
      BEGIN DELETE FROM ${table} WHERE id=NEW.id${only}; END;
    CREATE TRIGGER IF NOT EXISTS ${table}_grant_removed
      AFTER DELETE ON grants WHEN OLD.status='active'
      BEGIN DELETE FROM ${table} WHERE id=OLD.id${only}; END;
    CREATE TRIGGER IF NOT EXISTS ${table}_grant_refused
      AFTER INSERT ON grants WHEN NEW.status IN ('revoked','rejected')
      BEGIN DELETE FROM ${table} WHERE id=NEW.id${only}; END;
    CREATE TRIGGER IF NOT EXISTS ${table}_administrator_revoked
      AFTER UPDATE OF status ON product_administrators WHEN OLD.status='active' AND NEW.status<>'active'
      BEGIN DELETE FROM ${table} WHERE id=NEW.id${only}; END;
    CREATE TRIGGER IF NOT EXISTS ${table}_request_withdrawn
      AFTER INSERT ON audit WHEN NEW.actor<>'retention' AND NEW.target IS NOT NULL
        AND NEW.action IN ('shared-registration','product-administrator-request','product-staff-request')
        AND json_extract(NEW.detail,'$.status') IN ('revoked','rejected','deleted')
      BEGIN DELETE FROM ${table} WHERE id=NEW.target${only}; END;
  `);
  verifyAuditChain();
  db.exec("CREATE INDEX IF NOT EXISTS audit_shared_registrations ON audit(target,seq) WHERE action='shared-registration'");
  db.exec("CREATE INDEX IF NOT EXISTS audit_product_administrator_requests ON audit(target,seq) WHERE action='product-administrator-request'");

  const audit = (actor, action, id, detail = {}) => {
    const previousRow = chainHead();
    const seq = (previousRow?.seq ?? 0) + 1;
    const at = Date.now();
    const serialized = JSON.stringify(detail);
    const prevHash = previousRow?.entry_hash ?? "";
    const entryHash = auditHash(prevHash, {
      seq,
      at,
      actor,
      action,
      target: id,
      detail: serialized,
    });
    return run(
      "INSERT INTO audit(seq,at,actor,action,target,detail,prev_hash,entry_hash) VALUES(?,?,?,?,?,?,?,?)",
      seq,
      at,
      actor,
      action,
      id,
      serialized,
      prevHash,
      entryHash,
    );
  };
  function atomic(fn) {
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      db.exec("COMMIT");
      return result;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }
  const lookup = (issuer, sub) =>
    one(
      "SELECT accounts.* FROM links JOIN accounts USING(id) WHERE issuer=? AND subject=?",
      issuer,
      sub,
    );
  const activeGrant = (id, product) =>
    one(
      "SELECT role FROM grants JOIN accounts USING(id) WHERE id=? AND product=? AND grants.status='active' AND accounts.status='active'",
      id,
      product,
    );
  const activeProductAdministrator = (id, product) =>
    one(
      "SELECT 1 FROM product_administrators JOIN accounts USING(id) WHERE id=? AND product=? AND product_administrators.status='active' AND accounts.status='active'",
      id,
      product,
    );
  const staffRequest = (id) => one(`SELECT json_extract(detail,'$.status') AS status
    FROM audit WHERE target=? AND action='product-staff-request' ORDER BY seq DESC LIMIT 1`, id)?.status;
  function requestProductStaff(id) {
    return atomic(() => {
      const account = one("SELECT status FROM accounts WHERE id=?", id);
      check(["active", "pending"].includes(account?.status) &&
        !one("SELECT 1 FROM account_deletion_requests WHERE id=?", id), "Account unavailable");
      // A request that is waiting or approved stands. One that was declined or
      // whose access was removed can be sent again for a fresh review.
      const previous = staffRequest(id);
      if (["pending", "active"].includes(previous) || ["agent", "support", "administrator"].includes(activeGrant(id, "pasofi")?.role) ||
          activeProductAdministrator(id, "pasofi")) return;
      audit(id, "product-staff-request", id, { product: "pasofi", role: "agent", status: "pending" });
      run("UPDATE accounts SET revision=revision+1 WHERE id=?", id);
    });
  }
  function recordRequest(id, tier, existing = true) {
    check(tier === "user" || tier === "admin", "Invalid registration type");
    if (registrations(db, id).has(tier)) return;
    audit(id, "shared-registration", id, { tier, status: "pending" });
    if (existing) run("UPDATE accounts SET revision=revision+1 WHERE id=?", id);
  }
  function recordProductAdministratorRequest(id, product) {
    if (productAdministratorRequests(db, id).has(product) ||
        one("SELECT 1 FROM product_administrators WHERE id=? AND product=? AND status='active'", id, product) ||
        one("SELECT 1 FROM grants WHERE id=? AND product=? AND role IN ('administrator','owner') AND status='active'", id, product))
      return;
    audit(id, "product-administrator-request", id, { product, status: "pending" });
    run("UPDATE accounts SET revision=revision+1 WHERE id=?", id);
  }
  function canActivateForProduct(id, product) {
    // An existing account can have dormant approvals from before this signup.
    // Leave them subject to a separate account-level decision.
    return !one("SELECT 1 FROM account_deletion_requests WHERE id=?", id) &&
      !one("SELECT 1 FROM grants WHERE id=? AND status='active' AND (product<>? OR role<>?)",
        id, product, accountProducts.get(product)?.role) &&
      !one("SELECT 1 FROM product_administrators WHERE id=? AND status='active'", id) &&
      ![...registrations(db, id).values()].includes("active");
  }
  function recordProductEnrollment(account, product, tier, application) {
    check(accountProducts.has(product), "Product unavailable");
    check(tier === "user" || tier === "admin", "Invalid registration type");
    if (tier === "admin") {
      recordProductAdministratorRequest(account.id, product);
      return;
    }
    if (!sharedProducts.has(product)) {
      recordAccessRequest(account.id, product);
      return;
    }
    const { id } = account;
    const { role } = accountProducts.get(product);
    if (application && ((account.status === "pending" && !canActivateForProduct(id, product)) ||
        one("SELECT 1 FROM account_deletion_requests WHERE id=?", id)))
      return;
    if (sharedRole(product, registrations(db, id), false) ||
        one("SELECT 1 FROM product_administrators WHERE id=? AND product=? AND status='active'", id, product))
      return;
    const inserted = run(
      "INSERT INTO grants(id,product,role,status) VALUES(?,?,?,'active') ON CONFLICT(id,product) DO NOTHING",
      id, product, role,
    );
    if (!inserted.changes) return;
    audit(id, "verified-product-enrollment", id, { product, role, status: "active", ...application });
    if (account.status === "pending" && canActivateForProduct(id, product)) {
      run("UPDATE accounts SET status='active' WHERE id=?", id);
      audit(id, "status", id, { kind: "status", status: "active" });
    }
    run("UPDATE accounts SET revision=revision+1 WHERE id=?", id);
  }
  function requestRegistration(id, tier, product = null, ...otherProducts) {
    return atomic(() => {
      const account = one("SELECT status FROM accounts WHERE id=?", id);
      check(["active", "pending"].includes(account?.status), "Account unavailable");
      if (!product) return recordRequest(id, tier);
      const requested = [product, ...otherProducts];
      check(tier === "admin" && requested.every(scope => accountProducts.has(scope)), "Invalid administrator request");
      for (const scope of requested) recordProductAdministratorRequest(id, scope);
    });
  }
  function register(issuer, sub, email, invitation = "", tier, product = null, application, activate = false) {
    return atomic(() => {
      check(
        typeof email === "string" &&
          email.length <= 254 &&
          /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim()),
        "Verified address required",
      );
      const contact = email.trim().toLowerCase();
      const linked = lookup(issuer, sub);
      if (linked) {
        // A disabled account must not mutate its verified contact or reopen
        // registrations just because the upstream provider signed it in.
        check(["active", "pending"].includes(linked.status), "Account unavailable");
        if (application) {
          const ordinary = registrations(db, linked.id).get("user");
          check(!["revoked", "rejected"].includes(ordinary) &&
            !one("SELECT 1 FROM account_deletion_requests WHERE id=?", linked.id),
            "Ordinary access needs review");
        }
        if (linked.email !== contact) {
          // Only the same verified issuer/subject may refresh its contact
          // address. An email collision never transfers another account.
          check(
            !one("SELECT id FROM accounts WHERE email=? COLLATE NOCASE AND id<>?", contact, linked.id),
            "Existing account needs ownership verification",
          );
          run("UPDATE accounts SET email=?,revision=revision+1 WHERE id=?", contact, linked.id);
          audit(linked.id, "verified-email-change", linked.id, {
            previous: linked.email,
            current: contact,
            issuer,
          });
        }
        if (product) recordProductEnrollment(linked, product, tier, application);
        else if (tier) recordRequest(linked.id, tier);
        return lookup(issuer, sub);
      }
      // A legacy address match demands separately verified immutable ownership.
      check(
        !one("SELECT id FROM accounts WHERE email=? COLLATE NOCASE", contact),
        "Existing account needs ownership verification",
      );
      let invite;
      if (invitation) {
        invite = one(
          "DELETE FROM invites WHERE hash=? AND expires>? AND email=? RETURNING email",
          digest(invitation),
          Date.now(),
          contact,
        );
        check(invite, "Invitation expired or unavailable");
      }
      const id = randomUUID();
      const status = activate ? "active" : "pending";
      run(
        "INSERT INTO accounts(id,email,status) VALUES(?,?,?)",
        id,
        contact,
        status,
      );
      run(
        "INSERT INTO links VALUES(?,?,?,?)",
        issuer,
        sub,
        id,
        "verified-provider-registration",
      );
      audit(id, invite ? "accept-invitation" : "register", id, {
        status,
      });
      if (product) recordProductEnrollment({ id, status }, product, tier, application);
      else if (tier !== undefined) recordRequest(id, tier ?? "user", false);
      return lookup(issuer, sub);
    });
  }
  function invite(actor, email) {
    check(
      typeof email === "string" &&
        /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) &&
        email.length <= 254,
      "Enter a valid address",
    );
    return atomic(() => {
      const contact = email.trim().toLowerCase();
      // Invitations are for new identities only. Do not create a link that
      // registration can never consume, or let an invitation appear to
      // bypass an existing (including suspended) account's review state.
      check(
        !one("SELECT 1 FROM accounts WHERE email=? COLLATE NOCASE", contact),
        "An account already exists for this address; manage the existing account",
      );
      const token = secret();
      run(
        "DELETE FROM invites WHERE expires<=? OR email=?",
        Date.now(),
        contact,
      );
      run(
        "INSERT INTO invites VALUES(?,?,?)",
        digest(token),
        contact,
        Date.now() + 86400000,
      );
      audit(actor, "invite", null, { email: contact });
      return token;
    });
  }
  function recordAccessRequest(id, product) {
    const requested = accountProducts.get(product);
    check(requested, "Product unavailable");
    // A delayed form submission must not replace an approved shared entry.
    if (sharedRole(product, registrations(db, id), false)) return;
    // A canonical Documents record would supersede the existing Engineering decision.
    if (product === "internal-documents" &&
        one("SELECT 1 FROM grants WHERE id=? AND product='engineering-documents'", id)) return;
    const inserted = run(
      "INSERT INTO grants(id,product,role,status) VALUES(?,?,?,'pending') ON CONFLICT(id,product) DO NOTHING",
      id, product, requested.role,
    );
    if (!inserted.changes) return;
    run("UPDATE accounts SET revision=revision+1 WHERE id=?", id);
    audit(id, "request-product-access", id, { product, role: requested.role });
  }
  function requestAccess(id, ...requestedProducts) {
    return atomic(() => {
      const account = one("SELECT status FROM accounts WHERE id=?", id);
      check(["active", "pending"].includes(account?.status), "Account unavailable");
      for (const product of requestedProducts) recordAccessRequest(id, product);
    });
  }
  // A requested closure immediately removes central access, while each
  // independently owned product and the credential provider must acknowledge
  // its own cleanup before anyone can call the process complete.
  // A short reference people can quote, without the ambiguous 0/O and 1/I.
  const referenceAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const deletionReference = () => "DEL-" + Array.from(randomBytes(8),
    (byte, index) => (index === 4 ? "-" : "") + referenceAlphabet[byte % referenceAlphabet.length]).join("");
  const legacyReference = id => "DEL-" + id.replaceAll("-", "").slice(0, 8).toUpperCase();
  const deletionTargets = [
    "auth0", "portal", "internal-documents", "pasofi", "security",
    "farmer", "logistics", "factory", "mobile", "ai", "drone", "robot",
  ];
  function requestDeletion(id, method = "authenticator") {
    check(["authenticator", "password"].includes(method), "Invalid verification method");
    return atomic(() => {
      const existing = one("SELECT requested_at,status,reference FROM account_deletion_requests WHERE id=?", id);
      if (existing) return { requestedAt: existing.requested_at, status: existing.status,
        reference: existing.reference ?? legacyReference(id), repeated: true };
      const account = one("SELECT status FROM accounts WHERE id=?", id);
      check(account && ["active", "pending"].includes(account.status), "Account unavailable");
      // Losing the only governance administrator would prevent independent
      // reviews and reconciliation of the deletion request.
      check(activeGrant(id, "identity")?.role !== "administrator", "Transfer Identity administration before requesting closure");
      const now = Date.now();
      const reference = deletionReference();
      run("INSERT INTO account_deletion_requests(id,requested_at,status,reference,method) VALUES(?,?,'requested',?,?)",
        id, now, reference, method);
      for (const target of deletionTargets)
        run("INSERT INTO account_deletion_outbox VALUES(?,?,'pending',NULL,?)", id, target, now);
      for (const [tier, status] of registrations(db, id)) {
        if (status === "active" || status === "pending")
          audit(id, "shared-registration", id, { tier, status: "revoked" });
      }
      for (const [product, status] of productAdministratorRequests(db, id)) {
        if (status === "active" || status === "pending")
          audit(id, "product-administrator-request", id, { product, status: "revoked" });
      }
      if (["active", "pending"].includes(staffRequest(id)))
        audit(id, "product-staff-request", id, { product: "pasofi", role: "agent", status: "revoked" });
      run("UPDATE grants SET status='revoked' WHERE id=? AND status IN ('active','pending')", id);
      run("UPDATE accounts SET status='suspended',revision=revision+1 WHERE id=?", id);
      run("DELETE FROM sessions WHERE id=?", id);
      audit(id, "request-account-deletion", id, { downstream: deletionTargets.length, reference, method });
      return { requestedAt: now, status: "requested", reference, repeated: false };
    });
  }
  // Requests still being worked through, oldest first, with each target's step.
  function deletionQueue() {
    return all(`SELECT r.id,r.requested_at,r.reference,r.method,a.email,a.revision
      FROM account_deletion_requests r JOIN accounts a USING(id)
      WHERE r.status='requested' ORDER BY r.requested_at`).map(request => ({
      ...request,
      reference: request.reference ?? legacyReference(request.id),
      steps: all("SELECT target,status,receipt,updated_at FROM account_deletion_outbox WHERE id=?", request.id)
        .sort((a, b) => deletionTargets.indexOf(a.target) - deletionTargets.indexOf(b.target)),
    }));
  }
  // An administrator records the outcome of one product's (or Auth0's) cleanup.
  function deletionStep(actor, id, target, status, receipt = "") {
    check(deletionTargets.includes(target), "Unknown deletion step");
    check(["completed", "failed"].includes(status), "Invalid deletion step status");
    const note = String(receipt ?? "").trim().slice(0, 500);
    return atomic(() => {
      check(one("SELECT 1 FROM account_deletion_requests WHERE id=? AND status='requested'", id),
        "This deletion request is already finished or doesn't exist");
      const step = one("SELECT status FROM account_deletion_outbox WHERE id=? AND target=?", id, target);
      check(step && step.status !== "completed", "This step is already done");
      run("UPDATE account_deletion_outbox SET status=?,receipt=?,updated_at=? WHERE id=? AND target=?",
        status, note || null, Date.now(), id, target);
      audit(actor, "account-deletion-step", id, { target, status, ...(note ? { receipt: note } : {}) });
    });
  }
  // Once every product and Auth0 have confirmed their cleanup, remove what
  // Identity itself holds about the person. The account id stays as a
  // pseudonymous anchor so the append-only audit chain remains verifiable.
  function finishDeletion(actor, id) {
    return atomic(() => {
      const request = one("SELECT reference FROM account_deletion_requests WHERE id=? AND status='requested'", id);
      check(request, "This deletion request is already finished or doesn't exist");
      check(!one("SELECT 1 FROM account_deletion_outbox WHERE id=? AND status<>'completed'", id),
        "Every step must be done before the deletion can be finished");
      const account = one("SELECT email FROM accounts WHERE id=?", id);
      const now = Date.now();
      run("DELETE FROM sessions WHERE id=?", id);
      run("DELETE FROM pasofi_authenticator_flows WHERE id=?", id);
      run("DELETE FROM staff_factor_sessions WHERE id=?", id);
      run("DELETE FROM trusted_browsers WHERE id=?", id);
      run("DELETE FROM account_authenticator_limits WHERE id=?", id);
      run("DELETE FROM account_authenticators WHERE id=?", id);
      run("DELETE FROM account_backup_codes WHERE id=?", id);
      run("DELETE FROM recovery_limit WHERE id=?", id);
      run("DELETE FROM mail_outbox WHERE account_id=?", id);
      run("DELETE FROM links WHERE id=?", id);
      run("DELETE FROM invites WHERE email=? COLLATE NOCASE", account.email);
      run("UPDATE product_administrators SET status='revoked',revision=revision+1 WHERE id=? AND status='active'", id);
      run("UPDATE grants SET status='revoked' WHERE id=? AND status IN ('active','pending')", id);
      run("UPDATE accounts SET email=?,status='suspended',revision=revision+1 WHERE id=?",
        "deleted-" + id + "@deleted.invalid", id);
      run("UPDATE account_deletion_requests SET status='reconciled',completed_at=? WHERE id=?", now, id);
      audit(actor, "complete-account-deletion", id, { reference: request.reference ?? legacyReference(id) });
    });
  }
  // Some current account state lives only in the audit log: shared
  // registrations (registrations), product administrator requests
  // (productAdministratorRequests) and PasoFi staff access (staffRequest). Each
  // reads the latest entry per tier or product. Before old history goes, the
  // latest of each that would go is recorded again, so pruning removes only
  // superseded history and nobody loses access or a pending request. Accounts
  // being deleted, or already deleted, carry nothing forward.
  const currentStateEntries = [
    ["shared-registration", "$.tier"],
    ["product-administrator-request", "$.product"],
    ["product-staff-request", "$.product"],
  ];
  function carryCurrentState(cutoff) {
    let carried = 0;
    for (const [action, key] of currentStateEntries) {
      const latest = all(`SELECT e.target, e.detail FROM audit e JOIN accounts a ON a.id=e.target
        WHERE e.action=? AND e.at<?
          AND e.seq=(SELECT max(seq) FROM audit WHERE target=e.target AND action=e.action
            AND json_extract(detail,'${key}') IS json_extract(e.detail,'${key}'))
          AND NOT EXISTS (SELECT 1 FROM account_deletion_requests d WHERE d.id=a.id)
          AND a.email NOT LIKE 'deleted-%@deleted.invalid'
        ORDER BY e.seq`, action, cutoff);
      for (const { target, detail } of latest) {
        const state = JSON.parse(detail);
        if (state.status === "deleted") continue;
        audit("retention", action, target, state);
        carried++;
      }
    }
    return carried;
  }
  // Removes what has passed its retention period: audit entries from before
  // the cutoff (the chain then continues from a checkpoint), finished deletion
  // records, and mail that is a week old. Current account state is carried
  // forward first (see carryCurrentState). Records what it did.
  function applyRetention(now = Date.now()) {
    const cutoff = retentionCutoff(now);
    return atomic(() => {
      const carried = carryCurrentState(cutoff);
      const boundary = one(`SELECT seq,entry_hash FROM audit
        WHERE seq < COALESCE((SELECT min(seq) FROM audit WHERE at>=?), 9007199254740991)
        ORDER BY seq DESC LIMIT 1`, cutoff);
      let auditEntries = 0;
      if (boundary) {
        run(`INSERT INTO audit_checkpoint VALUES(1,?,?,?,?)
          ON CONFLICT(id) DO UPDATE SET seq=excluded.seq,entry_hash=excluded.entry_hash,
            cutoff=excluded.cutoff,pruned_at=excluded.pruned_at`, boundary.seq, boundary.entry_hash, cutoff, now);
        auditEntries = run("DELETE FROM audit WHERE seq<=?", boundary.seq).changes;
      }
      const finished = all("SELECT id FROM account_deletion_requests WHERE status='reconciled' AND completed_at<?", cutoff);
      for (const { id } of finished) {
        run("DELETE FROM account_deletion_outbox WHERE id=?", id);
        run("DELETE FROM account_deletion_requests WHERE id=?", id);
      }
      const mails = run("DELETE FROM mail_outbox WHERE created_at<?", now - mailKeepFor).changes;
      if (auditEntries || finished.length || mails || carried)
        audit("retention", "apply-retention", null, { before: cutoff, auditEntries, deletionRecords: finished.length, mails, carried });
      return { auditEntries, deletionRecords: finished.length, mails, carried };
    });
  }
  // Someone who lost their phone sets up a new authenticator at their next
  // sign-in. Another administrator does this after confirming who they are.
  function resetAuthenticator(actor, id, revision) {
    check(actor !== id, "Another administrator must reset your own authenticator");
    return atomic(() => {
      const account = one("SELECT revision FROM accounts WHERE id=?", id);
      check(account && account.revision === revision, "Account changed; reload before editing");
      check(one("SELECT 1 FROM account_authenticators WHERE id=?", id), "This account has no authenticator to reset");
      run("DELETE FROM account_authenticators WHERE id=?", id);
      run("DELETE FROM account_backup_codes WHERE id=?", id);
      run("DELETE FROM account_authenticator_limits WHERE id=?", id);
      run("DELETE FROM staff_factor_sessions WHERE id=?", id);
      run("DELETE FROM trusted_browsers WHERE id=?", id);
      run("DELETE FROM pasofi_authenticator_flows WHERE id=?", id);
      run("DELETE FROM sessions WHERE id=?", id);
      run("UPDATE accounts SET revision=revision+1 WHERE id=?", id);
      audit(actor, "authenticator-reset", id, {});
    });
  }
  function change(actor, id, revision, operation, scopeProduct = null) {
    return atomic(() => {
      const current = one("SELECT * FROM accounts WHERE id=?", id);
      check(
        current && current.revision === revision,
        "Account changed; reload before editing",
      );
      if (operation.kind === "product-staff-review") {
        check(scopeProduct === "pasofi" && actor !== id &&
          (activeGrant(actor, "identity")?.role === "administrator" ||
           activeGrant(actor, platformGrant)?.role === "administrator" ||
           activeGrant(actor, "pasofi")?.role === "administrator" || activeProductAdministrator(actor, "pasofi")),
        "A PasoFi administrator must review this request");
        const previous = staffRequest(id);
        // Removed staff access can be restored as it was, without a new request.
        check((previous === "pending" && ["active", "rejected", "deleted"].includes(operation.status)) ||
          (previous === "active" && operation.status === "revoked") ||
          (previous === "revoked" && operation.status === "active"), "The request has changed. Reload before reviewing.");
        check(["active", "pending"].includes(current.status) && one("SELECT 1 FROM links WHERE id=? LIMIT 1", id) &&
          !one("SELECT 1 FROM account_deletion_requests WHERE id=?", id), "A verified account is required");
        if (operation.status === "active" && current.status === "pending") {
          check(canActivateForProduct(id, "pasofi"), "Ask an Identity administrator to review this account before approving access");
          run("UPDATE accounts SET status='active' WHERE id=?", id);
          audit(actor, "status", id, { kind: "status", status: "active" });
        }
        audit(actor, "product-staff-request", id, { product: "pasofi", role: "agent", status: operation.status });
        run("UPDATE accounts SET revision=revision+1 WHERE id=?", id);
        return;
      }
      if (operation.kind === "platform-administrator" ||
          (operation.kind === "status" && operation.status !== "active" && activeGrant(id, platformGrant))) {
        check(!scopeProduct && actor !== id && activeGrant(actor, platformGrant)?.role === "administrator",
          "Independent platform administrator required");
        if (operation.kind === "platform-administrator") {
          check(current.status === "active" &&
            one("SELECT 1 FROM links WHERE id=? LIMIT 1", id) &&
            ["active", "revoked"].includes(operation.status), "An active verified account and valid role state are required");
          const previous = activeGrant(id, platformGrant);
          check(operation.status === "active" ? !previous : previous?.role === "administrator",
            "Platform administrator access changed; reload before editing");
          run("INSERT INTO grants VALUES(?,?,'administrator',?) ON CONFLICT(id,product) DO UPDATE SET status=excluded.status",
            id, platformGrant, operation.status);
          run("DELETE FROM sessions WHERE id=?", id);
          run("UPDATE accounts SET revision=revision+1 WHERE id=?", id);
          audit(actor, "grant", id, { kind: "grant", product: platformGrant, role: "administrator", status: operation.status });
          return;
        }
      }
      if (scopeProduct) {
        const review = operation.kind === "product-administrator-review";
        check(Object.hasOwn(products, scopeProduct), "Product unavailable");
        check(
          (review || operation.kind === "product-administrator") && operation.product === scopeProduct,
          "Product administrators may only manage their own administrator list",
        );
        // Only the stored role opens Identity administration, so an entry in this
        // list would show someone as an administrator without the access.
        check(scopeProduct !== "identity" || operation.status !== "active",
          "Give Identity administrator access from the person's account, under Manage product access");
        check(actor !== id, "Ask another product administrator to change your own access");
        check(one("SELECT 1 FROM links WHERE id=? LIMIT 1", id), "A verified account is required");
        const request = productAdministratorRequests(db, id).get(scopeProduct);
        if (review) {
          check(request === "pending" && ["active", "rejected", "deleted"].includes(operation.status),
            "The request has changed. Reload before reviewing.");
          check(["active", "pending"].includes(current.status), "Account unavailable");
          if (operation.status !== "active") {
            audit(actor, "product-administrator-request", id, { product: scopeProduct, status: operation.status });
            run("UPDATE accounts SET revision=revision+1 WHERE id=?", id);
            return;
          }
          if (current.status === "pending") {
            check(canActivateForProduct(id, scopeProduct), "Ask an Identity administrator to review this account before approving product access");
            run("UPDATE accounts SET status='active' WHERE id=?", id);
            audit(actor, "status", id, { kind: "status", status: "active" });
          }
        } else {
          check(current.status === "active", "Administrator access requires an active account");
          check(["active", "revoked"].includes(operation.status), "Invalid administrator state");
        }
        if (operation.status === "revoked") {
          const remaining = one(
            `SELECT count(*) AS n FROM (
              SELECT id FROM product_administrators JOIN accounts USING(id)
                WHERE product=? AND product_administrators.status='active' AND accounts.status='active'
              UNION
              SELECT id FROM grants JOIN accounts USING(id)
                WHERE product=? AND role='administrator' AND grants.status='active' AND accounts.status='active'
            )`,
            scopeProduct,
            scopeProduct,
          ).n;
          check(remaining > 1, "Keep at least one active product administrator");
        }
        const explicitAdministrator = one(
          "SELECT 1 FROM grants WHERE id=? AND product=? AND role='administrator' AND status='active'",
          id,
          scopeProduct,
        );
        if (operation.status === "revoked") {
          run(
            "UPDATE grants SET status='revoked' WHERE id=? AND product=? AND role='administrator' AND status='active'",
            id,
            scopeProduct,
          );
          run("UPDATE product_administrators SET status='revoked',revision=revision+1 WHERE id=? AND product=? AND status='active'", id, scopeProduct);
        } else if (!explicitAdministrator) {
          run(
            "INSERT INTO product_administrators(id,product,status) VALUES(?,?,?) ON CONFLICT(id,product) DO UPDATE SET status=excluded.status,revision=product_administrators.revision+1",
            id,
            scopeProduct,
            operation.status,
          );
        }
        run("UPDATE accounts SET revision=revision+1 WHERE id=?", id);
        if (request)
          audit(actor, "product-administrator-request", id, { product: scopeProduct, status: operation.status });
        audit(actor, operation.status === "active" ? "administrator-grant" : "administrator-revoke", id, {
          product: scopeProduct,
          role: "administrator",
          status: operation.status,
        });
        return;
      }
      if (operation.kind === "status") {
        check(
          ["active", "pending", "suspended", "rejected"].includes(
            operation.status,
          ),
          "Invalid status",
        );
        if (operation.status === "active")
          check(!one("SELECT 1 FROM account_deletion_requests WHERE id=?", id),
            "Account closure pending; reconcile before reactivation");
        if (actor === id)
          check(
            operation.status === "active",
            "Self-suspension is unavailable",
          );
        run("UPDATE accounts SET status=? WHERE id=?", operation.status, id);
        if (operation.status !== "active")
          run("DELETE FROM sessions WHERE id=?", id);
      } else if (operation.kind === "registration") {
        check(actor !== id && (activeGrant(actor, "identity")?.role === "administrator" ||
          activeGrant(actor, platformGrant)?.role === "administrator"), "Independent Identity administrator required");
        const previous = registrations(db, id).get(operation.tier);
        check(previous && (
          (["pending", "revoked", "rejected"].includes(previous) && operation.status === "active") ||
          (previous === "pending" && ["rejected", "deleted"].includes(operation.status)) ||
          (previous === "active" && operation.status === "revoked")
        ), "Invalid registration decision");
        audit(actor, "shared-registration", id, { tier: operation.tier, status: operation.status });
        run("UPDATE accounts SET revision=revision+1 WHERE id=?", id);
        return;
      } else if (operation.kind === "review") {
        const requested = accountProducts.get(operation.product);
        check(requested && requested.role === operation.role, "Invalid requested role");
        check(["active", "rejected", "deleted"].includes(operation.status), "Invalid review decision");
        const result = operation.status === "deleted"
          ? run("DELETE FROM grants WHERE id=? AND product=? AND role=? AND status='pending'",
              id, operation.product, operation.role)
          : run("UPDATE grants SET status=? WHERE id=? AND product=? AND role=? AND status='pending'",
              operation.status, id, operation.product, operation.role);
        check(result.changes === 1, "Request changed; reload before reviewing");
      } else if (operation.kind === "grant") {
        check(
          Object.hasOwn(products, operation.product) &&
            products[operation.product].includes(operation.role),
          "Invalid product role",
        );
        check(
          ["active", "revoked"].includes(operation.status),
          "Invalid access state",
        );
        if (actor === id && operation.product === "identity")
          check(operation.status === "active", "Self-removal is unavailable");
        // The first entry of its own can take away a role that came from a
        // registration. The triggers above cannot see that role.
        const inherited = one("SELECT 1 FROM grants WHERE id=? AND product=?", id, operation.product)
          ? null : sharedRole(operation.product, registrations(db, id), true);
        if (inherited && inherited !== operation.role) {
          run("DELETE FROM staff_factor_sessions WHERE id=?", id);
          run("DELETE FROM trusted_browsers WHERE id=?", id);
          run("DELETE FROM pasofi_authenticator_flows WHERE id=? AND verified_at IS NOT NULL", id);
        }
        run(
          "INSERT INTO grants VALUES(?,?,?,?) ON CONFLICT(id,product) DO UPDATE SET role=excluded.role,status=excluded.status",
          id,
          operation.product,
          operation.role,
          operation.status,
        );
        // Taking the administrator role away here also ends the assignment made
        // through the product's own administrator list. Otherwise that separate
        // record would keep the person an administrator.
        if (operation.status === "revoked" || !["administrator", "owner"].includes(operation.role)) {
          const ended = run(
            "UPDATE product_administrators SET status='revoked',revision=revision+1 WHERE id=? AND product=? AND status='active'",
            id, operation.product,
          ).changes;
          const approved = productAdministratorRequests(db, id).get(operation.product) === "active";
          if (approved)
            audit(actor, "product-administrator-request", id, { product: operation.product, status: "revoked" });
          if (ended) audit(actor, "administrator-revoke", id, {
            product: operation.product, role: "administrator", status: "revoked",
          });
        }
      } else throw new Rejected("Unknown operation");
      run("UPDATE accounts SET revision=revision+1 WHERE id=?", id);
      audit(actor, operation.kind, id, operation);
    });
  }
  const legacyAdministratorGrants = all(
    "SELECT id,product,status FROM grants WHERE role='admin'",
  ).filter((grant) => products[grant.product]?.includes("administrator"));
  if (legacyAdministratorGrants.length) atomic(() => {
    for (const grant of legacyAdministratorGrants) {
      run(
        "UPDATE grants SET role='administrator' WHERE id=? AND product=? AND role='admin'",
        grant.id,
        grant.product,
      );
      audit("system:administrator-role-migration", "administrator-role-renamed", grant.id, {
        product: grant.product,
        from: "admin",
        to: "administrator",
        status: grant.status,
      });
    }
  });
  return {
    currentFile,
    db,
    one,
    all,
    run,
    audit,
    verifyAuditChain,
    verifyAuditEvents,
    applyRetention,
    appendAuditEvent,
    atomic,
    lookup,
    activeGrant,
    activeProductAdministrator,
    staffRequest,
    requestProductStaff,
    register,
    requestAccess,
    requestRegistration,
    requestDeletion,
    deletionQueue,
    deletionStep,
    finishDeletion,
    deletionTargets,
    resetAuthenticator,
    invite,
    change,
  };
}
