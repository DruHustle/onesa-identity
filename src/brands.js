import { AsyncLocalStorage } from "node:async_hooks";

// Identity pages a person reaches from a product (sign-in checks, registration,
// access requests) wear that product's colours, type and name, so the step feels
// like part of the app they came from. Values follow each app's live styles.
// Pages without a product keep the Onesa account look.
//
// Headers and emails show the Onesa lockup (owner standard, 2026-12-11): the mark,
// "onesa", then `word`, the product's customer-facing name in lowercase, small and
// in `wordInk`, a soft tint of the product accent that keeps 4.5:1 on the header.
// Pages with no product and Company Portal pages (the intranet look) show the company
// lockup instead: "onesa" with the main logo's boxed "UG" and no mark (owner, 2026-12-12).
// `mark` is the product's own icon where it has one (src/web.js holds the SVGs:
// Farmer's leaf and Factory's factory from their live sites, the Logistics truck
// the owner asked for on 2026-12-11); "initial" shows the name's first letter.
// Colours every light palette shares, and the browser's own controls to match.
const lightSuite = { scheme: "light", danger: "#8F2934", dangerLine: "#CBA6AB", dangerSoft: "#FFF3F4" };
const onesa = {
  name: "Onesa", label: "", lockup: "ug",
  font: "Arial, Helvetica, sans-serif",
  bg: "#F5F8F7", surface: "#FFFFFF", ink: "#172B4D", heading: "#102B29", muted: "#526B69",
  line: "#D9E6E1", field: "#7B8F8E", soft: "#FBFDFC", tint: "#F0F8F5",
  accent: "#0B725E", accentHover: "#095C4D", onAccent: "#FFFFFF", link: "#087F68", focus: "#0B725E",
  headerBg: "transparent", headerInk: "#102B29", headerLine: "#D9E6E1", top: "#00B894", radius: "10px",
  ...lightSuite, mark: "onesa",
};
const darkSuite = (accent, extra = {}) => ({
  scheme: "dark", danger: "#FFB1B8", dangerLine: "#8A4A54", dangerSoft: "#3A1D26",
  bg: "#0B1523", surface: "#111E30", ink: "#E5EDF6", heading: "#F4F8FC", muted: "#A9B8C9",
  line: "#22344D", field: "#61738D", soft: "#14243A", tint: "#14243A",
  accent, accentHover: accent, onAccent: "#0B1523", link: accent, focus: accent,
  headerBg: "#0B1523", headerInk: "#E5EDF6", headerLine: "#22344D", top: accent, radius: "6px",
  font: "Arial, Helvetica, sans-serif", ...extra,
});
const brands = new Map([
  ["pasofi", {
    name: "PasoFi", label: "An Onesa Mobile product", word: "pasofi", wordInk: "#73B0F8",
    font: "\"Plus Jakarta Sans Variable\", \"Plus Jakarta Sans\", Inter, -apple-system, \"Segoe UI\", sans-serif",
    bg: "#F3F5F8", surface: "#FFFFFF", ink: "#0A1628", heading: "#001A33", muted: "#52617A",
    line: "#DCE3EC", field: "#7B8A99", soft: "#F7F9FC", tint: "#EEF4FE",
    accent: "#0070F2", accentHover: "#005ACC", onAccent: "#FFFFFF", link: "#0063D6", focus: "#0070F2",
    headerBg: "#001A33", headerInk: "#FFFFFF", headerLine: "#001A33", top: "#0070F2", radius: "999px",
    // The "An Onesa Mobile product" line is lime in the PasoFi app and web header.
    labelInk: "#C7F5B5",
    ...lightSuite, mark: "wifi",
  }],
  ["mobile", {
    name: "Onesa Mobile", label: "Made to go further", word: "mobile", wordInk: "#C7F5B5",
    font: "Inter, -apple-system, \"Segoe UI\", sans-serif",
    bg: "#F4F7F5", surface: "#FFFFFF", ink: "#001A33", heading: "#001A33", muted: "#4D6075",
    line: "#DCE5E0", field: "#7C8C99", soft: "#F8FBF9", tint: "#EEF9EA",
    accent: "#001A33", accentHover: "#0B2C4F", onAccent: "#C7F5B5", link: "#0B5A2E", focus: "#3C9D56",
    headerBg: "#001A33", headerInk: "#FFFFFF", headerLine: "#001A33", top: "#C7F5B5", radius: "8px",
    // The app icon's deep green, so the tile shows against the navy header.
    ...lightSuite, mark: "bars", markBg: "#103C35",
  }],
  ["farmer", {
    name: "Onesa Farmer", label: "From first rains to market day", word: "farmer", wordInk: "#00703C",
    font: "Inter, -apple-system, \"Segoe UI\", sans-serif",
    bg: "#F6F8F4", surface: "#FFFFFF", ink: "#14263A", heading: "#14263A", muted: "#4F6152",
    line: "#DDE6DA", field: "#7C8C82", soft: "#FAFCF8", tint: "#EEF6EE",
    accent: "#00703C", accentHover: "#005A30", onAccent: "#FFFFFF", link: "#00703C", focus: "#00703C",
    headerBg: "#FFFFFF", headerInk: "#14263A", headerLine: "#DDE6DA", top: "#00703C", radius: "999px",
    ...lightSuite, mark: "leaf",
  }],
  ["factory", {
    name: "Onesa Factory", label: "Your factory floor, in sharp focus", word: "factory", wordInk: "#FFC097",
    font: "-apple-system, \"Segoe UI\", sans-serif",
    ...darkSuite("#FF8C42", { bg: "#0A0E27", surface: "#121735", ink: "#E8ECF1", heading: "#FFFFFF",
      line: "#252B52", soft: "#161C3F", tint: "#161C3F", onAccent: "#0A0E27", headerBg: "#0A0E27", headerLine: "#252B52",
      font: "-apple-system, \"Segoe UI\", sans-serif" }),
    mark: "factory",
  }],
  ["logistics", {
    name: "Onesa Logistics", label: "Keep every delivery on course", word: "logistics", wordInk: "#A6E7F0",
    ...darkSuite("#5ED3E4", { bg: "#0D1725", onAccent: "#102332", headerBg: "#0D1725",
      font: "-apple-system, \"Segoe UI\", sans-serif" }),
    mark: "truck",
  }],
  ["ai", { name: "Onesa AI", label: "", word: "ai", wordInk: "#A6F3E7", ...darkSuite("#5EEAD4"), mark: "initial" }],
  ["drone", { name: "Onesa Drone", label: "Intelligent delivery. Beyond roads.", word: "drone", wordInk: "#ADE8DB", ...darkSuite("#6AD6BE"), mark: "initial" }],
  ["robot", { name: "Onesa Robot", label: "", word: "robot", wordInk: "#A6F3E7", ...darkSuite("#5EEAD4"), mark: "initial" }],
  ["security", {
    name: "Onesa Security", label: "See what matters. Act with confidence.", word: "security", wordInk: "#A6ECD9",
    ...darkSuite("#5EDDB9", { bg: "#080F1A", surface: "#0F1A2A", ink: "#E8F0F9", onAccent: "#051917", headerBg: "#080F1A",
      font: "Inter, -apple-system, \"Segoe UI\", sans-serif" }),
    mark: "initial",
  }],
  ["intranet", {
    name: "Onesa Intranet", label: "", lockup: "ug",
    ...darkSuite("#8EE2CC", { bg: "#111D1B", surface: "#172725", ink: "#E3EFED", heading: "#F2FAF8", muted: "#A9C2BD",
      line: "#29403C", field: "#627D78", soft: "#1C2F2C", tint: "#1C2F2C", onAccent: "#102B29", headerBg: "#111D1B",
      headerLine: "#29403C", radius: "8px", font: "system-ui, sans-serif" }),
    mark: "initial",
  }],
]);
for (const alias of ["portal", "internal-documents"]) brands.set(alias, brands.get("intranet"));

const scope = new AsyncLocalStorage();
/** Runs a request with room for the product its pages should wear. */
export const withBrandScope = (callback) => scope.run({ product: null }, callback);
/** Records the product once a handler knows it. Unknown products keep the Onesa look. */
export function useBrand(product) {
  const state = scope.getStore();
  if (state && typeof product === "string" && brands.has(product)) state.product = product;
}
export function currentBrand() {
  const product = scope.getStore()?.product;
  return product ? { product, ...brands.get(product) } : { product: null, ...onesa };
}
export const brandedProducts = () => Array.from(brands.keys());
/** The palette a product wears, or null for products that keep the Onesa look. */
export const productBrand = (product) => brands.get(product) ?? null;
