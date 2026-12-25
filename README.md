# jprs-secom-revoke

`jprs-secom-revoke` is a batch TLS and S/MIME certificate revocation checker for the December 2026 SECOM Trust Systems, JPRS, and NII UPKI forced revocation incident ([Mozilla Bugzilla #2096366](https://bugzilla.mozilla.org/show_bug.cgi?id=2096366) | [Bug #2104473](https://bugzilla.mozilla.org/show_bug.cgi?id=2104473)). It probes live TLS endpoints in batches, evaluates PEM certificates and SHA-256 fingerprints offline against the official 152,917-entry `TLS.zip` list, and tracks daily `.jp` domain migration progress.

- **Web App:** https://jprs-secom-revoke.conao3.com
- **Impact Statistics:** https://jprs-secom-revoke.conao3.com/stats/ | https://jprs-secom-revoke.conao3.com/en/stats/
- **License:** Apache-2.0

## Problem and Solution

SECOM Trust Systems operated issuing CAs whose serial-number generator seeded Java `SHA1PRNG` with a time-dependent value derived from CA startup time. Following Mozilla's determination on 2026-12-11, forced revocation took effect on December 19, 2026 (JST) for affected ACME certificates and standard certificates with replacements already issued, and on December 22, 2026 (JST) for the remaining affected JPRS certificates ([JPRS December 18 schedule update](https://jprs.jp/pubcert/info/notice/20261213-certificate-reissue.html)). Exceptions where JPRS confirmed a serious risk to human life or critical infrastructure are coordinated on separate dates with SECOM Trust Systems; this checker determines whether a certificate falls within the affected issuance scope and cannot determine individual revocation dates.

Incident disclosures cited 141,218 unexpired TLS certificates (plus 1,961 S/MIME certificates) at the time of determination, whereas Bugzilla #2096366 attachment `9697840` (`TLS.zip`) lists 152,917 SHA-256 fingerprints covering every affected TLS certificate issued before remediation (`2026-11-05T10:57:00Z`), including certificates that had already expired or been replaced. The 1,961 S/MIME certificates do not appear in `TLS.zip`; verify S/MIME certificates by passing their PEM blocks, which are checked against the 2 affected SECOM S/MIME issuing CAs and the `2026-11-05T13:00:00Z` (`22:00 JST`) cutoff.

Auditing dozens of hosts by hand requires running `openssl s_client` in a loop, extracting DER fingerprints and `notBefore` timestamps, comparing 13 TLS and 2 S/MIME issuer DNs against brand-specific cutoffs, and searching a 152,917-line text file. You can run batch checks in the browser at https://jprs-secom-revoke.conao3.com (up to 30 public hosts per run, with PEM and SHA-256 inputs evaluated entirely client-side) or scan internal networks from the local CLI.

### Before: Manual `openssl` Loop

```bash
for host in jprs.jp certs.nii.ac.jp www.secomtrust.net github.com; do
  cert=$(openssl s_client -connect "${host}:443" -servername "${host}" </dev/null 2>/dev/null)
  fp=$(printf '%s\n' "$cert" | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
  printf '%s\n' "$cert" | openssl x509 -noout -issuer -dates
  grep -i "sha256=${fp}" TLS.txt || echo "not in TLS.txt"
done
```

### After: Single Batch Command

```bash
pnpm run cli -- check --targets jprs.jp certs.nii.ac.jp www.secomtrust.net github.com --output table
```

```text
STATUS   TARGET             ISSUER                                         NOT BEFORE           DETAIL
-------- ------------------ ---------------------------------------------- -------------------- --------------------------
AFFECTED jprs.jp            JPRS OV RSA CA 2024 G1                         2026-09-07T06:43:35Z official_list_match
SAFE     certs.nii.ac.jp    NII Open Domain CA - G8 RSA                    2026-11-11T15:04:48Z reissued_after_remediation
SAFE     www.secomtrust.net SECOM Passport for Web EV RSA CA 2024          2026-09-04T03:16:11Z unaffected_ca
SAFE     github.com         Sectigo Public Server Authentication CA DV E36 2026-10-30T00:00:00Z unaffected_ca
```

## Prerequisites

- **Node.js >= 22.18.0** (runs TypeScript entry points directly)
- **pnpm** (`pnpm@12.9.0`)
- **unzip** (used by `pnpm run build:index` to extract `TLS.zip`)
- Or **Nix** (`nix develop` provides Node.js 24, `pnpm`, a `vp` wrapper for the project-local vite-plus, `unzip`, and headless OpenJDK 21)

## CLI Usage

Build the local 16-shard `TLS.zip` index once, then scan public or internal targets:

```bash
pnpm install && pnpm run build:index
pnpm run cli -- check --targets jprs.jp certs.nii.ac.jp internal.corp.local:8443 --output table
node src/cli.ts check --targets jprs.jp --output text
```

`package.json` declares the CLI as the `jprs-secom-revoke` command. With Nix, run it from a checkout without a build step; the package bundles the index:

```bash
nix run . -- check --targets jprs.jp --output table
```

### Offline PEM Checks, CT Lookups, and CI

Verify PEM certificate files, stdin streams, or target lists without opening TLS connections to the certificate hosts:

```bash
pnpm run cli -- check --pem-file certificates.pem --ci
cat certificates.pem | pnpm run cli -- check --pem-file - --output table
pnpm run cli -- check --targets-file targets.txt --output json --ci
```

- `--output text | table | json`: Selects compact single-line text, padded ASCII columns, or JSON (`{ "results": CheckResultItem[], "checkedAt": string }`, the same shape as `POST /api/check`).
- `--targets-file <path>` and `--pem-file <path|->`: Repeatable file flags (`--option=value` syntax is also accepted). Target files accept one host or 64-character SHA-256 hex fingerprint per line, ignoring blank lines and `#` comments.
- `--include-ct`: Queries `https://crt.sh` over HTTPS when a host presents a safe CDN or proxy edge certificate, checking for unexpired affected certificates behind the proxy. It looks up the exact hostname and, if that has no match, the parent wildcard (`*.example.jp` for `www.example.jp`). Omit `--include-ct` when scanning confidential internal hostnames.
- `--timeout <ms>` and `--concurrency <n>`: TLS probe timeout per host (default `8000`) and number of inputs checked at once (default `8`, maximum `256`).
- `--fail-on affected | warning`: Selects the lowest severity that fails the run. `--ci` is the same as `--fail-on affected`.

| Exit code | Meaning                                                                                                                                |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `0`       | The batch completed. With `--ci` or `--fail-on`, no result reached the selected severity.                                              |
| `1`       | With `--ci` or `--fail-on`: at least one result reached the selected severity.                                                         |
| `2`       | With `--ci` or `--fail-on`: at least one check errored, including corrupted `public/data/tls/*.bin` shards. Takes precedence over `1`. |
| `252`     | Invalid CLI arguments, unreadable input files, or no index shards.                                                                     |

### Verdict Notes

- `affected_expired`: The certificate is in the affected scope but has already expired. The status stays `affected` because the certificate must still be replaced wherever it is in use.
- `sha256_not_in_official_list`: The status is `safe`, but a fingerprint alone does not reveal the issuing CA, issue date, or expiry, and `TLS.zip` contains no S/MIME certificates. Check the PEM for a definitive verdict.
- Verdicts are based on the issuing CA name, issue date, and the official list. OCSP and CRL status is not queried, and a host that serves both RSA and ECDSA certificates is judged by the one it selects for the probe.

## HTTP API

The Cloudflare Worker and local Vite dev server (`pnpm run dev`) expose two endpoints:

- `GET /api/health`: Returns `200 OK` with `{ "ok": true }` (`405 Method Not Allowed` with `Allow: GET` for other HTTP methods).
- `POST /api/check`: Accepts JSON `{ "targets": string[], "includeCt"?: boolean }` with 1 to 30 targets per request and a 64 KiB maximum body size. Responds with `Cache-Control: no-store` and `{ "results": CheckResultItem[], "checkedAt": string }`. Loopback, RFC 1918, link-local, CGNAT, ULA, reserved internal suffixes, and DNS records resolving to private or reserved IP ranges are rejected; use the local CLI to scan private networks.

`POST /api/check` also applies these limits:

- **Ports:** Only `443`, `465`, `636`, `853`, `993`, `995`, `4443`, `8443`, `9443`, and `10443` are probed. Other ports return an `error` result for that target; the CLI has no port restriction.
- **Certificate Transparency:** With `includeCt`, up to 10 hosts per request are looked up, each with at most two `crt.sh` requests. Remaining hosts report `ctError`.
- **Origin:** Requests whose `Origin` or `Sec-Fetch-Site` header indicates another site return `403`. Clients that send neither header, such as `curl`, are accepted.
- **Rate:** The Worker allows 20 requests per minute per client IP (per /64 for IPv6) in each Cloudflare location, then returns `429` with `Retry-After: 60`.

## Impact Statistics

The `/stats/` and `/en/stats/` pages publish daily TLS migration snapshots across 119,984 `.jp` domains sampled from Certificate Transparency (57,809 affected hosts at baseline), segmented by Issuing CA brand (JPRS, SECOM, NII UPKI) and `.jp` domain category (`ac.jp`, `go.jp`, `lg.jp`, `ed.jp`, `or.jp`, `co.jp`, `ne.jp`, and general `.jp`). An external scheduler runs `pnpm run survey:daily` (`scripts/run-daily-survey.ts`) at 00:00 JST and dispatches the deploy workflow; `.github/workflows/daily-survey.yml` is a manual fallback.

In `src/data/survey-snapshots.json`, `reissuedAfterRemediation` and the per-brand `reissued` counters cover every resolved host, whether it was reissued by an affected CA or migrated to another CA. `migratedToOtherCa` counts the subset known to have migrated and is absent from snapshots that did not record it.

## Known Limitations

- **TLS 1.2 Handshake Probe:** `src/core/tls-probe.ts` sends a TLS 1.2 `ClientHello` so it can read the cleartext `Certificate` handshake message without an external TLS library. Servers configured exclusively for TLS 1.3 abort the handshake (typically with TLS alert `70`, `protocol_version`); the checker reports an `openssl s_client` command whose PEM output can be verified offline in the Web UI or via `--pem-file`.
- **Public Worker Network Scope:** Cloudflare Workers (`cloudflare:sockets`) can only connect to public Internet destinations, and `/api/check` blocks private or reserved hostnames and IP addresses. Use `pnpm run cli` on an internal host to check private endpoints.

## Screenshots

### Batch Checker

![jprs-secom-revoke batch checker](images/checker.png)

### OpenJDK SHA1PRNG Reproducibility Lab

![jprs-secom-revoke SHA1PRNG lab](images/lab.png)

## How It Works

1. **Pure TypeScript TLS 1.2 Handshake Probe (`src/core/tls-probe.ts`):** Opens a TCP socket (`cloudflare:sockets` in Cloudflare Workers, `node:net` in the local CLI), sends a TLS 1.2 `ClientHello` (omitting SNI for IP literals), and parses the cleartext `Certificate` handshake message directly.
2. **Pure TypeScript ASN.1 DER / PEM Parser (`src/core/x509.ts`):** Extracts the SHA-256 fingerprint, serial number, issuer and subject DNs, SANs, validity timestamps, signature algorithm, and OCSP/CRL URLs using Web Crypto.
3. **Exact Official `TLS.zip` Matching (`src/core/sha256-index.ts`):** `scripts/build-tls-index.ts` builds 16 sorted 32-byte binary shards (`public/data/tls/0.bin`..`f.bin`, 152,917 fingerprints) from Bugzilla #2096366 attachment `9697840`. Both the Worker and the browser run exact 256-bit binary search over a ~305 KiB shard.
4. **Bit-Exact OpenJDK `SHA1PRNG` (`src/core/sha1prng.ts`):** Implements FIPS 180-4 SHA-1 and OpenJDK `sun.security.provider.SecureRandom` state updates and little-endian `setSeed(long)` encoding, verified byte-for-byte against OpenJDK.

## Development

```bash
pnpm install
pnpm run build:index
pnpm exec vp run check
pnpm run build
```

`nix flake check` builds the package and runs the same checks in the Nix sandbox. `scripts/build-tls-index.ts` accepts a local `TLS.zip` path as its only argument and rejects an archive whose SHA-256 differs from the pinned digest.

## License

Apache-2.0. See [LICENSE](LICENSE).
