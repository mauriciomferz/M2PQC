# M2PQC migration site and exposure viewer

A responsive, frontend-only React application for post-quantum cryptography migration and local exploration of M2PQC exposure reports. Built with React, TypeScript, Vite, Tailwind CSS, and self-hosted variable fonts.

## Run locally

Use **Node.js 26.15.1 LTS** for the qualified release runtime. No `nvm` installation is required; an official Node.js installer or a workspace-local Node.js binary works.

```bash
npm install
npm run dev
```

The Vite development server accepts standard CLI host and port arguments. Open `/toolkit` for the report viewer.

## Exposure report viewer

The viewer loads a real scan of the intentionally vulnerable synthetic app in `../toolkit/synthetic-app`. It supports local `report.json` imports, work queues, search and filters, expandable redacted evidence, remediation details, current-report JSON downloads, and companion CBOM/SARIF/remediation downloads for the demo.

The browser never performs scans and never uploads imported reports. Use the CLI in `../toolkit` to scan source code. Its README documents installation, configuration, baselines, CI behavior, artifacts, and limitations. Demo assets live separately in `public/demo/` and are loaded at runtime.

## Qualification evidence

The toolkit route also presents the verified Toolkit 0.3.0 qualification run on **Node.js 26.15.1 LTS with OpenSSL 3.5.10**: 153 selected NIST known-answer cases, eight interoperability profiles, 16 two-way operations, and 26 passing regression tests. It provides the local release-gate command, exact scope and limitations, and downloads for all three JSON reports. The UI distinguishes this evidence from exhaustive ACVP/ACVTS validation, protocol approval, HSM custody, CMVP validation, and production approval.

After regenerating toolkit evidence, synchronize validated public copies with:

```bash
npm run sync:qualification
```

The synchronization script checks pass counts, summary consistency, approval disclaimers, and the absence of private-key, seed, and shared-secret fields before writing `public/qualification/`. The CI qualification workflow runs this step from fresh toolkit output so the app cannot silently use stale evidence.

## Production build

```bash
npm run build
npm run preview
```

## Verification

With the production preview running on port 7100:

```bash
npm run verify
```

The Playwright check covers both routes at 375, 768, 1024, and 1440 pixel viewports, horizontal overflow, console errors, missing assets, navigation, qualification deep links and evidence downloads, release-command clipboard feedback, mobile-menu keyboard behavior, deployment switching, form validation, tailored readiness results, reset behavior, report filtering, keyboard-operated finding details, invalid and valid local imports, clipboard feedback, and every demo download. Screenshots are written to `verification/`.

## Source structure

- `src/pages/Home.tsx` — landing-page content and sections
- `src/pages/Toolkit.tsx` — interactive local exposure report viewer
- `src/types/report.ts` — report schema types and import validation
- `src/toolkit.css` — responsive report-viewer design
- `src/sections/Header.tsx` — responsive navigation
- `src/sections/DeploymentExplorer.tsx` — interactive deployment architectures
- `src/sections/ReadinessCheck.tsx` — local readiness assessment
- `src/sections/QualificationEvidence.tsx` — tested qualification results, CI command, limitations, and JSON downloads
- `src/components/QuantumVisual.tsx` — decorative hybrid-cryptography visual
- `src/index.css` — design tokens, responsive layout, and reduced-motion behavior

The readiness check stores nothing and sends no data over the network. Imported exposure reports remain in browser memory and are not persisted or transmitted.
