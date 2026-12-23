# dsh-cert-expiry-doctor

Zero-token X.509, ACME & cert-manager TLS lifecycle auditor: flags Let's Encrypt staging ACME URLs in prod ClusterIssuers, cert-manager Certificates omitting renewBefore, committed PEM private key blocks, weak RSA 1024-bit cert specs, and Certificates relying on CommonName without dnsNames SANs.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `cert_expiry_doctor_scan`: Scan cert-manager YAML and TLS manifests for staging ACME URLs, missing renewBefore, committed PEM keys, weak RSA 1024 specs, and missing dnsNames SAN.
- `cert_expiry_doctor_generate_cert`: Generate hardened cert-manager ECDSA P-256 Certificate YAML with 30d renewBefore from 'name=app-tls namespace=prod domain=app.example.com issuer=letsencrypt-prod'.

## Develop

```bash
npm run check
```

## License

MIT
