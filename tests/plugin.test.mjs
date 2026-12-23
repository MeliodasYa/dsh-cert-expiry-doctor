import assert from "node:assert/strict";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("scanner catches all 5 Certificate lifecycle flaws", () => {
  const dirty = [
    "kind: Certificate",
    "server: https://acme-staging-v02.api.letsencrypt.org/directory",
    "algorithm: RSA",
    "size: 1024",
    "-----" + "BEGIN RSA PRIVATE KEY" + "-----",
  ].join("\n");
  assert.equal(new Set(scanText(dirty, "cert.yaml").map((f) => f.ruleId)).size, 5);
  assert.equal(scanText(generate().code, "ok.yaml").length, 0);
});

test("generator rejects staging issuer and emits ECDSA Certificate", () => {
  assert.equal(generate({ input: "issuer=letsencrypt-staging" }).ok, false);
  const res = generate({ input: "name=app-tls namespace=prod domain=app.example.com issuer=letsencrypt-prod" });
  assert.equal(res.ok, true);
  assert.equal(res.code.includes("renewBefore: 720h"), true);
});

test("Cordis plugin owner gate works", async () => {
  const routes = []; const tools = new Map();
  applyPlugin({ inject: (deps, fn) => {
    if (deps.includes("tools")) fn({ tools: { register: (t) => tools.set(t.name, t) } });
    if (deps.includes("webServer")) fn({ connection: { ownerId: "u1" }, webServer: { register: (r) => routes.push(r) } });
  }});
  let status = 0; const resMock = { headersSent: false, writeHead: (s) => { status = s; }, end: () => {} };
  await routes[0].handler({ method: "GET", url: "/dsh-cert-expiry-doctor/api/state", headers: {} }, resMock, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ method: "GET", url: "/dsh-cert-expiry-doctor/api/state", headers: {} }, resMock, { principal: { kind: "owner" } });
  assert.equal(status, 200); assert.equal(tools.size, 2);
});
