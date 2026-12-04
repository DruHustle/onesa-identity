import test from "node:test";
import assert from "node:assert/strict";
import { brandedProducts, currentBrand, useBrand, withBrandScope } from "../src/brands.js";
import { accountProducts } from "../src/store.js";

test("pages keep the Onesa look until a request names a known product", async () => {
  assert.equal(currentBrand().product, null);
  await withBrandScope(async () => {
    assert.equal(currentBrand().name, "Onesa");
    useBrand("unknown-product"); assert.equal(currentBrand().product, null);
    useBrand("pasofi"); assert.equal(currentBrand().name, "PasoFi");
    assert.equal(currentBrand().headerBg, "#001A33");
  });
  await withBrandScope(async () => assert.equal(currentBrand().product, null));
});

test("every account product has a brand", () => {
  for (const product of accountProducts.keys()) assert.ok(brandedProducts().includes(product), product);
});
