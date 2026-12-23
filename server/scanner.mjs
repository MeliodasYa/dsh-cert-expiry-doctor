import path from "node:path";

const EXTS = new Set([".swift", ".plist", ".xml", ".kt", ".java", ".dart", ".cs", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".html", ".sql", ".json", ".yml", ".yaml", ".hcl", ".conf", ".sh"]);

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  const base = path.basename(norm);
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js") || base === "package-lock.json" || base === "last-scan.json") return false;
  return EXTS.has(path.extname(norm));
}

function codeLines(text, ext) {
  let src = String(text || "");
  const hashComment = ext === ".py" || ext === ".yml" || ext === ".yaml" || ext === ".hcl" || ext === ".conf" || ext === ".sh";
  const sqlComment = ext === ".sql";
  if (!hashComment && !sqlComment && ext !== ".xml" && ext !== ".plist" && ext !== ".html") src = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  return src.split(/\r?\n/).map((line) => {
    if (hashComment) return line.replace(/(^|\s)#.*$/, "$1");
    if (sqlComment) return line.replace(/(^|\s)--.*$/, "$1");
    return line.replace(/(^|[^:"'\\])\/\/.*$/, "$1");
  });
}

export function scanText(rawText, fileLabel = "k8s/cert.yaml") {
  const ext = path.extname(String(fileLabel).toLowerCase());
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, ext);
  const full = lines.join("\n");
  const findings = [];
  const push = (ruleId, severity, i, col, message, fixHint) => {
    findings.push({ ruleId, severity, file: fileLabel, line: i + 1, column: Math.max(1, col + 1), snippet: String(rawLines[i] || "").trim().slice(0, 140), message, fixHint });
  };
  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;
    if (/acme-staging-v02\.api\.letsencrypt\.org/.test(code)) {
      push("CERT_ACME_STAGING_URL_IN_PROD", "HIGH", i, 0,
        "Let's Encrypt staging ACME endpoint issues browser-untrusted certificates.",
        "Switch prod ClusterIssuer server to https://acme-v02.api.letsencrypt.org/directory.");
    }
    if (/kind\s*:\s*Certificate\b/.test(code)) {
      if (!/renewBefore\s*:/.test(full)) {
        push("CERT_MISSING_RENEW_BEFORE", "MEDIUM", i, 0,
          "cert-manager Certificate omits explicit renewBefore renewal lead time.",
          "Configure renewBefore: 720h (30 days) so renewal failures alert well before expiry.");
      }
      if (!/dnsNames\s*:/.test(full)) {
        push("CERT_MISSING_DNS_NAMES_SAN", "HIGH", i, 0,
          "Certificate omits dnsNames Subject Alternative Names (modern TLS rejects CN-only certs).",
          "Declare explicit dnsNames: ['app.example.com'].");
      }
    }
    if (/BEGIN\s+(?:RSA\s+|EC\s+)?PRIVATE\s+KEY/.test(code)) {
      push("CERT_COMMITTED_PEM_PRIVATE_KEY", "CRITICAL", i, 0,
        "Embedded PEM private key block detected inside repository manifest/config.",
        "Revoke and rotate the key immediately; let cert-manager generate keys dynamically.");
    }
    if (/size\s*:\s*(?:512|1024)\b/.test(code) && /RSA/i.test(full)) {
      push("CERT_WEAK_RSA_1024_KEY_SIZE", "CRITICAL", i, 0,
        "RSA key size <= 1024 bits is insecure and rejected by CAs and browsers.",
        "Use ECDSA 256 or RSA 2048/3072.");
    }
  }
  return findings;
}
