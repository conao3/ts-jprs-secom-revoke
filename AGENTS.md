# AGENTS.md

`ts-jprs-secom-revoke` is a full-TypeScript Cloudflare Workers web application and CLI for checking whether TLS/S/MIME certificates are affected by the 2026-12-19 SECOM Trust Systems / JPRS / NII UPKI forced revocation incident ([Mozilla Bugzilla #2096366](https://bugzilla.mozilla.org/show_bug.cgi?id=2096366), [Bug #2104473](https://bugzilla.mozilla.org/show_bug.cgi?id=2104473)).

## Stack

- Runtime & Language: Node >= 22.18, TypeScript (strict, erasable syntax), Cloudflare Workers (`cloudflare:sockets` + Static Assets).
- Web UI: React 19, `react-aria-components`, Tailwind CSS v4 (`@tailwindcss/vite`), `lucide-react`, Zod 4 (`z.config({ jitless: true })`).
- Toolchain: `vite-plus` (`vp check`, `vp test`, `vp build`), `wrangler` for Cloudflare deployment to `jprs-secom-revoke.conao3.com`.
- Visual direction: combines `conao3/ts-elispore` editorial warmth and expandable rows with `sancode-org/sanchoris` operational status colors and monospace terminal blocks.

## Verification

Run these inside `nix develop`; its shell hook sets `TSRS_BINARY` so that type-aware lint works on NixOS.

```bash
pnpm run build:index
pnpm exec vp check
pnpm exec vp test
pnpm run build
```

## Architecture

- `src/core/revocation-rules.ts`: Official 13 TLS + 2 S/MIME Issuing CAs, exact remediation cutoffs, verdict evaluation.
- `src/core/x509.ts`: Pure TypeScript ASN.1 DER X.509 parser and PEM decoder (runs in Workers, browser, and Node).
- `src/core/tls-probe.ts`: Pure TypeScript TLS 1.2 ClientHello + Certificate handshake extractor over portable `TcpConnector`.
- `src/core/sha256-index.ts`: Binary search against 16 sorted 32-byte shards generated from Bugzilla #2096366 `TLS.zip` (152,917 SHA-256 fingerprints).
- `src/core/sha1prng.ts`: Bit-exact pure TypeScript implementation of OpenJDK `SHA1PRNG` for demonstrating time-seeded serial reproducibility.
- `src/seo.ts`: Path routes (`/`, `/lab/`, `/incident/`, `/en/`, `/en/lab/`, `/en/incident/`), per-page titles, descriptions, canonical/hreflang, Open Graph, and JSON-LD shared by the app and the build.
- `src/prerender.ts`: Renders each route with `react-dom/server` into the built `index.html`; `vite.config.ts` runs it in `closeBundle` and writes `dist/**/index.html`.
- `src/worker.ts`: Cloudflare Worker serving `/api/check` via `cloudflare:sockets` and prerendered static assets via `env.ASSETS` (unknown paths return `404.html`).
- `src/cli.ts`: Node CLI for scanning internal or private hosts locally.
