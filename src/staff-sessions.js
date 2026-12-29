import { createRemoteJWKSet, jwtVerify } from "jose";
import { internalProducts } from "./store.js";

const claims = "https://onesa.eu/claims/";
const lifetime = 8 * 3600;
// Auth0 issues the token by its own clock.
const clockSkew = 30;
const refused = () => Response.json({ active: false });

// An internal staff tool keeps its own session for the working day of one
// authenticator code and asks here, every few minutes, whether that sign-in
// still stands (docs/admin-sessions.md, "Company Portal: a working day").
//
// Two requests share the address. With the access token of a sign-in that has
// just finished, the tool names that sign-in. Without a token it asks about a
// name. The token is Auth0's signed proof of who signed in and when the code was
// entered. The name is a random value only the tool's server knows, so neither
// request needs a shared key, and the answer holds nothing but the role.
export function staffSessions(store, env, authenticator, decide,
  keys = createRemoteJWKSet(new URL(".well-known/jwks.json", env.issuer), { timeoutDuration: 3000 })) {
  // The person's present role in this tool, or nothing. Platform administrators
  // verify at every sign-in, so no sign-in of theirs is kept.
  const standing = (actor, resource) => {
    const decision = decide(actor, resource);
    return decision?.require_mfa === true && decision.platform_administrator !== true &&
      decision.product === resource.product ? decision : null;
  };
  const answer = (actor, decision, verifiedAt) => Response.json({ active: true, user_id: actor.id,
    product: decision.product, roles: decision.roles, mfa_time: Math.floor(verifiedAt / 1000) });

  return async request => {
    if (!authenticator) return new Response(null, { status: 503 });
    let body;
    try { body = await request.json(); } catch { return new Response(null, { status: 400 }); }
    const { audience, session } = body ?? {};
    const resource = typeof audience === "string" ? env.resources.get(audience) : undefined;
    if (!resource || !internalProducts.has(resource.product)) return refused();
    // The product is part of the name, so one tool's name says nothing to
    // another, and no name can be an Auth0 session or an Onesa AI sign-in.
    if (typeof session !== "string" || !session.startsWith(resource.product + ":") ||
        !/^[\w-]{43}$/.test(session.slice(resource.product.length + 1))) return refused();
    const now = Date.now();

    const authorization = request.headers.get("authorization");
    if (authorization === null) {
      const known = authenticator.staffSession(session, now);
      const actor = known && store.one("SELECT * FROM accounts WHERE id=?", known.id);
      const decision = actor && standing(actor, resource);
      return decision ? answer(actor, decision, known.verified_at) : refused();
    }

    if (authorization.length > 16400 || !/^Bearer [\w-]+\.[\w-]+\.[\w-]+$/.test(authorization)) return refused();
    let payload;
    try {
      ({ payload } = await jwtVerify(authorization.slice(7), keys, {
        issuer: env.issuer, audience, algorithms: ["RS256"], requiredClaims: ["sub", "iat", "exp"],
      }));
    } catch {
      return refused();
    }
    const seconds = Math.floor(now / 1000), factor = payload[claims + "mfa_time"], products = payload[claims + "products"];
    if (typeof payload.sub !== "string" || !payload.sub || payload.sub.length > 512 ||
        !resource.clients.includes(payload.azp) ||
        !Number.isSafeInteger(payload.iat) || payload.iat > seconds + clockSkew || seconds - payload.iat >= 300 ||
        !Array.isArray(products) || products.length !== 1 || products[0] !== resource.product ||
        !Number.isSafeInteger(factor) || factor <= 0 || factor > seconds || seconds - factor >= lifetime)
      return refused();
    const actor = store.lookup(env.issuer, payload.sub);
    const decision = actor && actor.id === payload[claims + "user_id"] && standing(actor, resource);
    // The code itself must still count: access withdrawn since the sign-in took it away.
    const verifiedAt = decision && authenticator.nameStaffSession(actor.id, session, factor, now);
    return verifiedAt ? answer(actor, decision, verifiedAt) : refused();
  };
}
