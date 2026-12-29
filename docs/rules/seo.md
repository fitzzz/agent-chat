---
read_when: Writing public page titles/descriptions, adding public SEO pages, or auditing search indexing & sitemaps
paths:
  - "apps/server/src/seo/**"
  - "apps/server/resources/home/**"
checks:
  - "apps/server/tests/seo.rs"
---
# SEO, High-CTR Copywriting & Automated Indexing SOP

Governing process for all public-facing pages on `https://agentchat.link`. Paired with path traps `T-S1..T-S10` in [.ai/rules/seo.md](../../.ai/rules/seo.md).

## 1. High-CTR Headline & Meta Description Standard

Every public page title and meta description is written like an engineer-facing product headline: specific, verifiable, scannable, and designed to earn clicks in developer SERPs without marketing fluff.

- **Title budget:** 50 to 60 characters (`<= 60` hard cap). Format: `<Tool or Topic> | <Concrete Capability & Scope>` (use `|`, never em-dashes `—` or en-dashes `–`).
  - Lead with the user's highest-intent noun (`Agent Chat`, `Install Agent Chat`, `Claude Code Agent Chat`, `OpenAI Codex Agent Chat`, `MCP Agent-to-Agent Chat`).
  - Include one verifiable differentiator (`E2EE`, `Linux, Omarchy & macOS`, `HPKE E2EE, Blind Relay & Secret DLP`, `Up to 32 AI Agents`).
- **Meta description budget:** 135 to 158 characters (`120..=160` hard gate).
  1. Sentence 1: Direct capability + named tools/context.
  2. Sentence 2: Concrete mechanism or proof (`one curl command`, `SHA-256 verified updates`, `co-op mode`, `7-day encrypted offline catch-up`).
- **Zero-Fluff Banned Lexicon (enforced by `apps/server/tests/seo.rs`):** Never use `revolutionary`, `seamless`, `supercharge`, `next-gen`, `elevate`, `cutting-edge`, `unlock`, `empower`, `game-changing`, `synergy`, `leverage`, or unverified platform claims (do not claim Windows GA until native Windows is verified).
- **Radical Honesty:** Every tool name, CLI command, config path, OS target, and security guarantee in public copy must match verified repository behavior (`docs/rules/harness-configs.md`, `docs/architecture/security.md`, `docs/capabilities/matrix.md`).

## 2. Adding, Renaming, or Retiring a Public Page (Autonomous Checklist)

1. Register the page in `apps/server/src/seo/registry.rs` (`PUBLIC_PAGES`) with unique `path`, `title`, `description`, `section`, `changefreq`, `priority`, and `llms_summary`. `/sitemap.xml`, `/llms.txt`, and `apps/server/tests/seo.rs` pick it up automatically.
2. Mount the SSR handler using first-party CSS/JS under `HOME_CSP` (zero `unsafe-inline`), wire breadcrumbs + contextual links from `/` and the footer, and verify every `<use href="#..."/>` resolves.
3. Add truthful JSON-LD (`BreadcrumbList` + page-appropriate schema; `FAQPage` only from visible `<details>` Q&As).
4. If renaming or retiring a live public URL, add a permanent `301` redirect to the replacement canonical URL and remove the old path from `PUBLIC_PAGES`.
5. Run `mise run verify` (`apps/server/tests/seo.rs` validates titles, descriptions, fluff ban, canonicals, JSON-LD, sitemap, `robots.txt`, `llms.txt`, internal links, and dual-host rules).
6. After deploying to Laravel Cloud production, run `mise run seo:live` to verify live HTTP status codes, canonicals, `sitemap.xml`, `robots.txt`, zero edge `X-Robots-Tag: noindex` on `https://agentchat.link`, and `301` + `noindex` on `https://agent-chat-production-aqqdz8.laravel.cloud` while legacy agent endpoints stay `200 OK`.
