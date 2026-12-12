import { accountProducts } from "./store.js";

export const infrastructureEntry = "infrastructure";
export const pasofiHotspotEntry = "pasofi-hotspot";
const webEntries = {
  [infrastructureEntry]: {
    product: "portal",
    tier: "admin",
    path: "/access-requested",
    destination: "https://it-infrastructure.onesa.eu/access-requested",
  },
  [pasofiHotspotEntry]: {
    product: "pasofi",
    tier: "user",
    path: "/?registration=complete",
    destination: "https://hotspot.pasofi.mobile.onesa.eu/?registration=complete",
  },
};

const productsWithApps = {
  ai:       ["https://platform.onesa.eu/auth/continue?registration=complete", "onesaai://account/registered"],
  drone:    ["https://drone.onesa.eu/?registration=complete", "onesadrone://account/registered"],
  robot:    ["https://robot.onesa.eu/console?registration=complete", "onesarobot://account/registered"],
  farmer:   ["https://farmer.onesa.eu/auth/registration/complete", "smartfarmer://onesa/registered"],
  factory:  ["https://factory.onesa.eu/#/login?registration=complete", "eu.onesa.factory://signin/registered"],
  logistics:["https://logistics.onesa.eu/#/login?registration=complete", "eu.onesa.logistics://signin/registered"],
  mobile:   ["https://mobile.onesa.eu/account/?registration=complete", "onesamobile://auth/registered"],
  pasofi:   ["https://pasofi.mobile.onesa.eu/?registration=complete", "com.onesa.pasofi.identity://login/registered"],
};

const production = Object.fromEntries(Object.entries(productsWithApps).map(([product, [web, app]]) =>
  [product, { web, ios: app, android: app }]));
production.portal = {
  web: {
    user: "https://portal.onesa.eu/account/registered",
    admin: "https://portal.onesa.eu/account/registered?audience=admin",
    [infrastructureEntry]: webEntries[infrastructureEntry].destination,
  },
};
production.pasofi.web = {
  user: productsWithApps.pasofi[0],
  admin: productsWithApps.pasofi[0],
  [pasofiHotspotEntry]: webEntries[pasofiHotspotEntry].destination,
};
production["internal-documents"] = { web: "https://docs.internal.onesa.eu/registration/return" };
// Security is web-only and requires an explicit Identity grant and a separate
// organization membership; it does not inherit shared user/admin access.
production.security = { web: "https://security.onesa.eu/?registration=complete" };

// Auth0 remains the issuer on auth.onesa.eu. A DNS-only provider domain
// must not be intercepted by the application; use the separate Account origin.
const productionAccountOrigins = new Set(["https://account.onesa.eu", "https://auth.onesa.eu"]);

const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
export const returnKey = (product, platform, tier, entry = null) =>
  entry === null ? [product, platform, tier].join("/") : [product, platform, tier, entry].join("/");
export function isRegistrationEntry(product, platform, tier, entry) {
  return platform === "web" && Object.hasOwn(webEntries, entry) &&
    webEntries[entry].product === product && webEntries[entry].tier === tier;
}
export function registrationReturns(origin, override) {
  const isProduction = productionAccountOrigins.has(origin);
  const entries = override ? JSON.parse(override) : isProduction ? production : {};
  if (!object(entries)) throw Error("Invalid registration return registry");
  const results = new Map();
  for (const [product, platforms] of Object.entries(entries)) {
    if (!accountProducts.has(product) || !object(platforms)) throw Error("Unknown registration return product");
    for (const [platform, target] of Object.entries(platforms)) {
      if (!["web", "ios", "android"].includes(platform) || (platform !== "web" && !Object.hasOwn(productsWithApps, product)))
        throw Error("Unsupported registration return platform");
      const tiers = typeof target === "string" ? { user: target, admin: target } : target;
      if (!object(tiers)) throw Error("Invalid registration return destinations");
      for (const [tier, raw] of Object.entries(tiers)) {
        if (Object.hasOwn(webEntries, tier)) {
          const entry = webEntries[tier];
          const url = typeof raw === "string" ? new URL(raw) : null;
          if (!isRegistrationEntry(product, platform, entry.tier, tier) || !url || url.protocol !== "https:" ||
              raw !== url.origin + entry.path || isProduction !== (raw === entry.destination))
            throw Error("Expected the registered " + tier + " landing");
          results.set(returnKey(product, platform, entry.tier, tier), raw);
          continue;
        }
        if (!["user", "admin"].includes(tier) || typeof raw !== "string" || raw.trim() !== raw)
          throw Error("Invalid registration return destination");
        const url = new URL(raw);
        const expectedNative = platform !== "web" ? new URL(productsWithApps[product][1]) : null;
        // Native enrollment must return to the exact registered app landing,
        // not merely a matching scheme/host or an attacker-controlled HTTPS URL.
        // This also rejects alternate paths, query payloads and fragments.
        const native = expectedNative !== null && url.href === expectedNative.href;
        if ((expectedNative !== null && !native) ||
            (expectedNative === null && url.protocol !== "https:") ||
            !url.hostname || url.username || url.password ||
            /(^|\/)callback(?:\/|$)/i.test(url.pathname) ||
            ["code", "state", "access_token", "id_token", "refresh_token"].some(key => url.searchParams.has(key)))
          throw Error("Expected a registered product landing or application link");
        results.set(returnKey(product, platform, tier), url.href);
      }
    }
  }
  return results;
}

// Where "Open <product>" in the account takes a person who already has
// access: the product's own start page, never a sign-up return page (Company
// Portal's return page only links back to the account, a loop). Product
// administrators open the product's administration screen.
const productionLaunchLinks = {
  portal: { user: "https://portal.onesa.eu/intranet", admin: "https://portal.onesa.eu/admin" },
  "internal-documents": "https://docs.internal.onesa.eu/",
  security: "https://security.onesa.eu/",
  farmer: "https://farmer.onesa.eu/",
  // Factory starts Onesa sign-in by itself for #/login?signin=onesa (smart-factory#59),
  // so people just signed in to Onesa don't click a second time. Administrators
  // land on Users & access. Older Factory releases ignore the marker.
  factory: {
    user: "https://factory.onesa.eu/#/login?signin=onesa",
    admin: "https://factory.onesa.eu/#/login?signin=onesa&returnTo=%23%2Fusers",
  },
  logistics: "https://logistics.onesa.eu/",
  ai: "https://platform.onesa.eu/",
  drone: "https://drone.onesa.eu/",
  robot: "https://robot.onesa.eu/console",
  mobile: "https://mobile.onesa.eu/account/",
  pasofi: { user: "https://pasofi.mobile.onesa.eu/", admin: "https://pasofi.mobile.onesa.eu/admin" },
};
export const launchKey = (product, tier) => product + "/" + tier;
/** Product start pages for the production Account; other deployments fall back to their return registry. */
export function productLaunchLinks(origin) {
  const links = new Map();
  if (!productionAccountOrigins.has(origin)) return links;
  for (const [product, target] of Object.entries(productionLaunchLinks)) {
    const tiers = typeof target === "string" ? { user: target, admin: target } : target;
    for (const [tier, url] of Object.entries(tiers)) links.set(launchKey(product, tier), url);
  }
  return links;
}
