# jprs-secom-revoke

Batch TLS and S/MIME certificate revocation checker for the SECOM Trust Systems / JPRS / NII UPKI forced revocation incident ([Mozilla Bugzilla #2096366](https://bugzilla.mozilla.org/show_bug.cgi?id=2096366), [Bug #2104473](https://bugzilla.mozilla.org/show_bug.cgi?id=2104473)).

- **Web App:** https://jprs-secom-revoke.conao3.com
- **License:** Apache-2.0

## Problem and Solution

SECOM Trust Systems operated issuing CAs whose serial-number generator seeded Java `SHA1PRNG` with a time-dependent value derived from CA startup time. Following Mozilla's determination on 2026-12-11, 141,218 valid TLS certificates (plus 1,961 S/MIME certificates) issued before `2026-11-05T10:57:00Z` across 13 JPRS, SECOM, and NII UPKI issuing CAs are scheduled for forced revocation starting December 19, 2026 (JST).

[JPRS updated its schedule on December 18](https://jprs.jp/pubcert/info/notice/20261213-certificate-reissue.html). All affected ACME certificates and affected standard certificates with replacements already issued remain scheduled for December 19 (JST). The remaining affected JPRS certificates are scheduled for December 22 unless JPRS confirms a serious risk to human life or critical infrastructure. In those cases, JPRS and SECOM Trust Systems will decide the date separately. The checker cannot determine individual revocation dates.

Running `openssl s_client` by hand across dozens of domains and cross-checking issuer names, cutoffs, and the 152,917-line `TLS.zip` list attached to Bugzilla #2096366 is error-prone. `jprs-secom-revoke` checks up to 30 public hosts at once from Cloudflare Workers (or unlimited internal hosts from the local CLI), verifies PEM certificates and SHA-256 fingerprints entirely client-side in the browser, and includes an OpenJDK-exact `SHA1PRNG` reproducibility lab.

### Run Locally (CLI)

```bash
pnpm install && pnpm run build:index
node src/cli.ts check --targets jprs.jp certs.nii.ac.jp www.secomtrust.net github.com --output text
```

### Offline PEM Checks and CI

Use the same local TLS.zip index to check a PEM certificate or bundle without connecting
to its host or querying Certificate Transparency:

```bash
node src/cli.ts check --pem-file certificates.pem --ci
cat certificates.pem | node src/cli.ts check --pem-file - --output text
node src/cli.ts check --targets-file targets.txt --output json --ci
```

File options can be repeated or mixed with positional targets. Target list files accept one
host or SHA-256 fingerprint per line, ignoring blank lines and `#` comments.
Only explicit host targets can start a TLS probe.

With the opt-in `--ci` flag, exit status is 1 when any result is affected, 2 when any check
errors (even if another result is affected), and 0 otherwise. Warnings remain visible but
do not fail the run. Without `--ci`, completed batches still exit 0. Invalid arguments
and unreadable input files exit 252. A missing or malformed TLS.zip shard is a check
error, not evidence that a certificate is unaffected.

### Example Output

```text
AFFECTED jprs.jp                          JPRS OV RSA CA 2024 G1                       2026-09-07T06:43:35Z (official_list_match)
SAFE     certs.nii.ac.jp                  NII Open Domain CA - G8 RSA                  2026-11-11T15:04:48Z (reissued_after_remediation)
SAFE     www.secomtrust.net               SECOM Passport for Web EV RSA CA 2024        2026-09-04T03:16:11Z (unaffected_ca)
SAFE     github.com                       Sectigo Public Server Authentication CA DV E36 2026-10-30T00:00:00Z (unaffected_ca)
```

## Screenshots

### Batch Checker

![jprs-secom-revoke batch checker](images/checker.png)

### OpenJDK SHA1PRNG Reproducibility Lab

![jprs-secom-revoke SHA1PRNG lab](images/lab.png)

## How It Works

1. **Pure TypeScript TLS 1.2 Handshake Probe (`src/core/tls-probe.ts`):** Opens a raw TCP socket (`cloudflare:sockets` in Cloudflare Workers, `node:net` in the local CLI), sends a TLS 1.2 `ClientHello` with SNI, and parses the cleartext `Certificate` handshake message directly without calling `openssl`.
2. **Pure TypeScript ASN.1 DER / PEM Parser (`src/core/x509.ts`):** Extracts the SHA-256 fingerprint, serial number, issuer/subject DN, SANs, validity dates, signature algorithm, and OCSP/CRL URLs using Web Crypto.
3. **Exact Official `TLS.zip` Matching (`src/core/sha256-index.ts`):** `scripts/build-tls-index.ts` builds 16 sorted 32-byte binary shards (`public/data/tls/0.bin`..`f.bin`, 152,917 fingerprints) from Bugzilla #2096366 attachment `9697840`. Both the Worker and the browser perform exact 256-bit binary search over a ~305 KiB shard.
4. **Bit-Exact OpenJDK `SHA1PRNG` (`src/core/sha1prng.ts`):** Implements FIPS 180-4 SHA-1 and OpenJDK's `sun.security.provider.SecureRandom` state update and little-endian `setSeed(long)` encoding, verified byte-for-byte against OpenJDK.

## Development

```bash
pnpm install
pnpm run build:index
pnpm exec vp check
pnpm exec vp test
pnpm run build
```

## License

Apache-2.0. See [LICENSE](LICENSE).
