<p align="center"><img src="docs/assets/banner.png" alt="jprs-secom-revoke: Batch TLS and S/MIME certificate checker and SHA1PRNG lab" width="880"></p>
<p align="center"><strong>Batch TLS and S/MIME certificate checker and SHA1PRNG lab</strong></p>
<p align="center"><a href="https://github.com/conao3/ts-jprs-secom-revoke/actions/workflows/ci.yml"><img src="https://github.com/conao3/ts-jprs-secom-revoke/actions/workflows/ci.yml/badge.svg?branch=master" alt="CI"></a> <a href="LICENSE"><img src="https://img.shields.io/github/license/conao3/ts-jprs-secom-revoke" alt="License: Apache-2.0"></a> <a href="https://github.com/conao3/ts-jprs-secom-revoke/stargazers"><img src="https://img.shields.io/github/stars/conao3/ts-jprs-secom-revoke?style=flat" alt="GitHub stars"></a></p>
<p align="center"><a href="#quick-start">Quick start</a> | <a href="#before-and-after">Before and after</a> | <a href="#cli-and-offline-checks">CLI and offline checks</a> | <a href="#core-modules">Core modules</a> | <a href="#name">Name</a> | <a href="#license">License</a> | <a href="https://jprs-secom-revoke.conao3.com/">Web app</a></p>
<h1>jprs-secom-revoke</h1>

The December 2026 SECOM Trust Systems, JPRS, and NII UPKI forced certificate revocation incident ([Mozilla Bugzilla #2096366](https://bugzilla.mozilla.org/show_bug.cgi?id=2096366) | [Bug #2104473](https://bugzilla.mozilla.org/show_bug.cgi?id=2104473)) left operators auditing large domain inventories against 13 affected TLS issuers, 2 S/MIME issuers, and 152,917 SHA-256 fingerprints in `TLS.zip` (attachment `9697840`). `jprs-secom-revoke` probes live TLS endpoints in batches, evaluates PEM bundles and SHA-256 fingerprints offline, and includes a bit-exact OpenJDK `SHA1PRNG` reproducibility lab.

- **Web app:** https://jprs-secom-revoke.conao3.com
- **Impact statistics:** https://jprs-secom-revoke.conao3.com/stats/ | https://jprs-secom-revoke.conao3.com/en/stats/

## Quick start

Run the CLI with Nix in one command (the package bundles the 16-shard `TLS.zip` index):

```bash
nix run github:conao3/ts-jprs-secom-revoke -- check --targets jprs.jp certs.nii.ac.jp www.secomtrust.net --output table
```

Or open https://jprs-secom-revoke.conao3.com in a browser to probe up to 30 public hosts per batch and evaluate PEM certificates or SHA-256 fingerprints client-side.

![Batch TLS and S/MIME certificate checker](images/checker.png)

## Before and after

Auditing dozens of hosts by hand means looping `openssl s_client` and `openssl x509`, normalizing SHA-256 fingerprints, grepping 152,917 lines in `TLS.txt`, and checking 13 TLS and 2 S/MIME issuer DNs against brand-specific cutoffs.

Before (manual `openssl` loop):

```bash
for host in jprs.jp certs.nii.ac.jp www.secomtrust.net github.com; do
  cert=$(openssl s_client -connect "${host}:443" -servername "${host}" </dev/null 2>/dev/null)
  fp=$(printf '%s\n' "$cert" | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
  printf '%s\n' "$cert" | openssl x509 -noout -issuer -dates
  grep -i "sha256=${fp}" TLS.txt || echo "not in TLS.txt"
done
```

After (single `jprs-secom-revoke` batch command):

```bash
jprs-secom-revoke check --targets jprs.jp certs.nii.ac.jp www.secomtrust.net github.com --output table
```

```text
STATUS    TARGET              ISSUER                                          NOT BEFORE            DETAIL
--------  ------------------  ----------------------------------------------  --------------------  --------------------------
AFFECTED  jprs.jp             JPRS OV RSA CA 2024 G1                          2026-09-07T06:43:35Z  official_list_match
SAFE      certs.nii.ac.jp     NII Open Domain CA - G8 RSA                     2026-11-11T15:04:48Z  reissued_after_remediation
SAFE      www.secomtrust.net  SECOM Passport for Web EV RSA CA 2024           2026-09-04T03:16:11Z  unaffected_ca
SAFE      github.com          Sectigo Public Server Authentication CA DV E36  2026-10-30T00:00:00Z  unaffected_ca
```

## CLI and offline checks

From a local checkout (Node.js >= 22.18.0, `pnpm`, and `unzip`), build the 16-shard `TLS.zip` index once and run `pnpm run cli` against public or private networks:

```bash
pnpm install && pnpm run build:index
pnpm run cli -- check --targets jprs.jp internal.corp.local:8443 --output table
pnpm run cli -- check --pem-file certificates.pem --ci
cat certificates.pem | pnpm run cli -- check --pem-file - --output table
pnpm run cli -- check --targets-file targets.txt --output json --ci
```

- `--targets-file <path|->`: reads 1 hostname or 64-character SHA-256 hex fingerprint per line, ignoring blank lines and `#` comments.
- `--pem-file <path|->`: checks all certificates in a local PEM bundle offline without opening TLS or CT connections. The 1,961 affected S/MIME certificates do not appear in `TLS.zip`; pass their PEM blocks to check them against the 2 affected SECOM S/MIME issuing CAs and the `2026-11-05T13:00:00Z` (`22:00 JST`) cutoff.
- `--include-ct`: queries https://crt.sh for host targets when a CDN or proxy hides an affected origin certificate. Omit this flag for confidential internal hostnames.
- `--output json | text | table`: selects JSON (default, matching `POST /api/check`), compact single-line text, or padded columns.
- `--timeout <ms>` and `--concurrency <n>`: sets per-host TLS probe timeout (default `8000`, max `600000`) and parallel worker count (default `8`, max `256`).
- `--fail-on affected | warning` and `--ci` (same as `--fail-on affected`): exits `0` when no result hits the threshold, `1` when a result reaches the threshold, `2` when any check errors, and `252` on invalid arguments or missing index shards.

The Cloudflare Worker and local dev server (`pnpm run dev`) expose `GET /api/health` (`{ "ok": true }`) and `POST /api/check` (1 to 30 public targets, 64 KiB max body, 20 requests/minute per client IP or IPv6 `/64`). `/api/check` rejects private IP ranges and non-standard ports; use the CLI to scan internal hosts.

The Web app also hosts an interactive OpenJDK `SHA1PRNG` reproducibility lab for inspecting how CA startup timestamps seed serial-number generation:

![OpenJDK SHA1PRNG reproducibility lab](images/lab.png)

## Core modules

- **TLS 1.2 handshake probe (`src/core/tls-probe.ts`):** Pure TypeScript TLS 1.2 `ClientHello` over `cloudflare:sockets` (Workers) or `node:net` (CLI) to read leaf and chain certificates. TLS 1.3-only servers abort with alert `70`, and the checker prints an `openssl s_client` command for offline `--pem-file` verification.
- **ASN.1 DER and PEM parser (`src/core/x509.ts`):** Extracts subject, issuer, SANs, serial number, validity timestamps, and Web Crypto SHA-256 fingerprints.
- **16-shard binary index (`src/core/sha256-index.ts`, `public/data/tls/0.bin`..`f.bin`):** Sorted 32-byte binary shards containing 152,917 SHA-256 fingerprints generated by `scripts/build-tls-index.ts` from the pinned `TLS.zip` digest.
- **OpenJDK `SHA1PRNG` (`src/core/sha1prng.ts`):** Implements FIPS 180-4 SHA-1 and `sun.security.provider.SecureRandom` state transitions, verified byte-for-byte against OpenJDK 21.

Run lint, typecheck, and formatting checks inside the Nix dev shell:

```bash
nix develop --command pnpm exec vp run check
```

## Name

The name joins `jprs`, `secom`, and `revoke` for the December 2026 JPRS, SECOM Trust Systems, and NII UPKI forced certificate revocation incident. This repository is an independent tool unaffiliated with JPRS, SECOM Trust Systems, or NII.

## License

Apache-2.0. See [LICENSE](LICENSE).
