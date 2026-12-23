function parseKv(input) {
  const out = {};
  for (const part of String(input || "").trim().split(/\s+/)) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}
export function generate({ input = "name=app-tls namespace=prod domain=app.example.com issuer=letsencrypt-prod" } = {}) {
  const kv = parseKv(input);
  const name = kv.name || "app-tls";
  const namespace = kv.namespace || "prod";
  const domain = kv.domain || "app.example.com";
  const issuer = kv.issuer || "letsencrypt-prod";
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domain) || issuer.includes("staging")) {
    return { ok: false, error: "domain must be valid hostname and issuer must not be staging." };
  }
  const lines = [
    "apiVersion: cert-manager.io/v1",
    "kind: Certificate",
    "metadata: { name: " + name + ", namespace: " + namespace + " }",
    "spec:",
    "  secretName: " + name + "-secret",
    "  duration: 2160h",
    "  renewBefore: 720h",
    "  privateKey: { algorithm: ECDSA, size: 256, rotationPolicy: Always }",
    "  dnsNames: [" + JSON.stringify(domain) + "]",
    "  issuerRef: { name: " + JSON.stringify(issuer) + ", kind: ClusterIssuer }",
  ];
  return { ok: true, name, namespace, domain, issuer, code: lines.join("\n") + "\n" };
}
