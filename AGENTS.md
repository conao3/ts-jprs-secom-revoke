# AGENTS.md

`ts-jprs-secom-revoke` is a full-TypeScript Cloudflare Workers web application and Node CLI for checking whether TLS and S/MIME certificates are affected by the December 2026 SECOM Trust Systems, JPRS, and NII UPKI forced revocation incident ([Mozilla Bugzilla #2096366](https://bugzilla.mozilla.org/show_bug.cgi?id=2096366) | [Bug #2104473](https://bugzilla.mozilla.org/show_bug.cgi?id=2104473)).

## Stack

- Runtime & Language: Node >= 22.18.0, TypeScript (strict, erasable syntax), Cloudflare Workers (`cloudflare:sockets` + Static Assets).
- Web UI: React 19, `react-aria-components`, Tailwind CSS v4 (`@tailwindcss/vite`), `lucide-react`, Zod 4 (`z.config({ jitless: true })`).
- Toolchain: `vite-plus` (`vp run check`, `vp check`, `vp test`, `vp build`), `wrangler` for Cloudflare deployment to `jprs-secom-revoke.conao3.com`.
- Visual direction: combines `conao3/ts-elispore` editorial warmth and expandable rows with `sancode-org/sanchoris` operational status colors and monospace terminal blocks.

## Verification

Run these inside `nix develop`; its shell hook sets `TSRS_BINARY` so type-aware lint works on NixOS, and matches `.github/workflows/ci.yml`:

```bash
pnpm run build:index
pnpm exec vp run check
pnpm run build
```

`pnpm exec vp run check` runs `vp check` (format, lint, and TypeScript checks) followed by `vp test`.

## Architecture

- `src/core/revocation-rules.ts`: Official 13 TLS and 2 S/MIME Issuing CAs, remediation cutoffs, OpenSSL helper command builder, and certificate verdict evaluation.
- `src/core/ip.ts`: Pure TypeScript IPv4/IPv6 literal parser and private/reserved range classifier used for SSRF guards and IP-literal SNI omission.
- `src/core/x509.ts`: Pure TypeScript ASN.1 DER X.509 parser and PEM decoder (runs in Cloudflare Workers, browsers, and Node).
- `src/core/tls-probe.ts`: Pure TypeScript TLS 1.2 `ClientHello` and `Certificate` handshake extractor over a portable `TcpConnector`.
- `src/core/sha256-index.ts`: Binary search over 16 sorted 32-byte shards generated from Bugzilla #2096366 `TLS.zip` (152,917 SHA-256 fingerprints).
- `src/core/checker.ts`: Target normalization, offline PEM and SHA-256 evaluation, live TLS host checking, and `crt.sh` Certificate Transparency lookup.
- `src/core/check-api.ts`: Shared `/api/health` and `/api/check` request validation and routing used by both the Cloudflare Worker and the Vite dev server.
- `src/core/node-transport.ts`: Node `net.Socket` TCP connector with DNS-lookup IP validation and filesystem shard loader with Promise caching.
- `src/core/sha1prng.ts`: Bit-exact pure TypeScript implementation of OpenJDK `SHA1PRNG` demonstrating startup-time serial reproducibility.
- `src/core/survey.ts` & `src/data/survey-snapshots.json`: Daily `.jp` CT migration survey schema, invariant validators, and time-series snapshots powering `/stats/` and `/en/stats/`.
- `src/seo.ts`: All 8 routes (`/`, `/stats/`, `/lab/`, `/incident/`, `/en/`, `/en/stats/`, `/en/lab/`, `/en/incident/`), localized titles, descriptions, canonical/hreflang links, Open Graph tags, JSON-LD, and dynamic `sitemap.xml` generation.
- `src/prerender.ts`: Renders all 8 routes with `react-dom/server` into the built `index.html`; `vite.config.ts` maps hashed asset URLs and writes `dist/**/index.html` and `dist/sitemap.xml`.
- `src/worker.ts` & `src/worker-env.d.ts`: Cloudflare Worker serving `/api/*` via `cloudflare:sockets`, `WeakMap`-cached shard assets, and prerendered static assets via `env.ASSETS` (`404.html` fallback).
- `src/cli.ts`: Node CLI (`pnpm run cli`) supporting `text`, `table`, and `json` output formats, offline PEM/stdin checks, and internal host scanning.
- `scripts/build-tls-index.ts`: Downloads Bugzilla #2096366 `TLS.zip` into an isolated temp directory, validates all 152,917 fingerprints, and writes `public/data/tls/0.bin`..`f.bin`.
- `scripts/run-daily-survey.ts`: Daily `.jp` domain TLS survey runner (`pnpm run survey:daily`) updating `src/data/survey-snapshots.json` from `data/survey-roster.json.gz`.
