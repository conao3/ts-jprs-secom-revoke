# jprs-secom-revoke

The December 2026 SECOM Trust Systems, JPRS, and NII UPKI forced certificate revocation incident ([Mozilla Bugzilla #2096366](https://bugzilla.mozilla.org/show_bug.cgi?id=2096366) | [Bug #2104473](https://bugzilla.mozilla.org/show_bug.cgi?id=2104473)) requires operators to check large domain inventories and offline certificate artifacts quickly. `jprs-secom-revoke` is a batch TLS and S/MIME certificate revocation checker and OpenJDK SHA1PRNG reproducibility lab built in TypeScript.

- **Web App:** <https://jprs-secom-revoke.conao3.com>
- **Impact Statistics:** <https://jprs-secom-revoke.conao3.com/stats/> | <https://jprs-secom-revoke.conao3.com/en/stats/>

## Quick start

Open <https://jprs-secom-revoke.conao3.com> in a browser to check affected certificates right away:

1. Enter one or more hostnames to run batch TLS 1.2 handshake probes against live endpoints.
2. Paste PEM-encoded certificates or SHA-256 fingerprints to run offline lookups against the official 152,917-entry `TLS.zip` dataset.
3. Review daily `.jp` domain migration tracking at `/stats/` (Japanese) or `/en/stats/` (English).

## Example checks

Input formats supported by the checker:

```text
# Live TLS endpoint batch
example.jp
mail.example.jp:443

# Offline SHA-256 fingerprint
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

For each entry, the checker returns the parsed X.509 subject, issuer, validity window, SHA-256 fingerprint, and whether the certificate matches the pinned `TLS.zip` revocation list.

## Core modules

- **TLS 1.2 handshake probe (`src/core/tls-probe.ts`):** Pure TypeScript TLS 1.2 client handshake for retrieving leaf and chain certificates from live endpoints in batches.
- **X.509 parser (`src/core/x509.ts`):** Pure TypeScript ASN.1 DER and PEM parser for extracting certificate fields and computing fingerprints.
- **Offline sharded index (`public/data/tls/0.bin`..`f.bin`):** 16-shard binary SHA-256 lookup index containing 152,917 fingerprints generated from the pinned `TLS.zip` release.
- **SHA1PRNG reproducibility lab (`src/core/sha1prng.ts`):** Interactive implementation for reproducing and inspecting OpenJDK SHA1PRNG behavior.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
