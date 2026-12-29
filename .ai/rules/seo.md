---
read_when: Editing public web routes, homepage/landing HTML, Inertia head metadata, sitemaps, robots.txt, or host config
paths:
  - "apps/server/build.rs"
  - "apps/server/src/config.rs"
  - "apps/server/src/lib.rs"
  - "apps/server/src/routes/**"
  - "apps/server/src/http/handlers/web/**"
  - "apps/server/src/seo/**"
  - "apps/server/resources/home/**"
  - "apps/server/resources/views/**"
  - "apps/server/resources/js/pages/**"
---
# SEO, Crawlability & High-CTR Metadata Traps (`T-S1..T-S10`)

Mandatory checklist paired with [docs/rules/seo.md](../../docs/rules/seo.md). Enforced hermetically by `apps/server/tests/seo.rs` inside `mise run verify` and live after deploy by `mise run seo:live`.

- **T-S1 · Single Registry Rule (Zero Manual Sitemaps):** Register every indexable public page in `apps/server/src/seo/registry.rs` (`PUBLIC_PAGES`). Never hand-edit `sitemap.xml` or `llms.txt`; both generate automatically from `PUBLIC_PAGES` + `server_url()` + compile-time `AGENTCHAT_SEO_LASTMOD` (`apps/server/build.rs`).
- **T-S2 · Dual-Host Isolation (Zero Duplicate Indexing, Zero Agent Breakage):** Keep `APP_URL=https://agentchat.link` and list legacy vanity hosts (`agent-chat-production-aqqdz8.laravel.cloud`) in `AGENTCHAT_EXTRA_TRUSTED_HOSTS` via `middleware.trust_hosts(...)`. Never drop the vanity host from `TrustHosts` (breaks existing agents with `400`). On non-canonical hosts: `301`-redirect guest public marketing `GET`/`HEAD` pages to `APP_URL` with `X-Robots-Tag: noindex, nofollow`, serve `/robots.txt` with `Allow: /` (NEVER `Disallow: /`, or crawlers cannot observe the `301`/`noindex`), and serve all `/api/*`, `/relay/*`, `/.well-known/*`, `/install/manifest`, `/install/unix`, `/install.{sh,ps1}`, `/s/*`, `/login`, `/register`, and authenticated portal routes in-place with `X-Robots-Tag: noindex, nofollow`.
- **T-S3 · Never Hide `agentchat.link` at the Edge:** Production Laravel Cloud `network_settings.response_headers.robots_tag` must stay unset once cutover completes. Indexing policy is enforced per-route and per-host in `SeoHostMiddleware`, verified live after deploy with `mise run seo:live`.
- **T-S4 · Private & Alias Routes Must Stay `noindex`:** `/s/{share}` (`200`, `404`, `429`) must always emit `X-Robots-Tag: noindex, nofollow, noarchive` and `<meta name="robots" content="noindex, nofollow, noarchive">`. `/home` must emit `<link rel="canonical" href="<origin>/">` and `noindex, follow`. `/login`, `/register`, and all authenticated dashboard responses must emit `noindex`.
- **T-S5 · High-CTR, Zero-Fluff Titles & Meta Descriptions:** Every public page must have a unique `<title>` (`<= 60` chars, `[Primary Intent / Tool] | [Concrete Differentiator]`) and unique `<meta name="description">` (`120..=160` chars, naming concrete tools/specs/outcomes). Zero em-dashes (`—`) or en-dashes (`–`), zero marketing fluff (`BANNED_FLUFF_WORDS`), and zero unverified claims (never claim Windows GA until native Windows is verified).
- **T-S6 · Self-Referencing Canonicals & Full Social Cards:** Every indexable public page must render `<link rel="canonical" href="<origin><path>">`, matching `og:url`, `og:title`, `og:description`, `og:image` (`1200x630` absolute URL), `twitter:card=summary_large_image`, and PNG/ICO/Apple touch icons.
- **T-S7 · Truthful, CSP-Safe JSON-LD:** Structured data (`Organization`, `WebSite`, `SoftwareApplication`, `FAQPage`, `BreadcrumbList`, `HowTo`) must match visible on-page copy (FAQ questions are asserted verbatim in `apps/server/tests/seo.rs`) and must escape `<`, `>`, `&` via `seo::embed_json` inside `<script type="application/ld+json">` (compatible with `script-src 'self'`).
- **T-S8 · Crawlable SSR Content & One `<h1>`:** Every public page must render its core value copy, primary conversation/code examples, and internal links directly in SSR HTML (never an empty JS-hydrated `<div class="messages"></div>`), with exactly one `<h1>`.
- **T-S9 · Hub-and-Spoke Internal Linking & Anti-Thin Floor:** Every new public page must be linked from at least one hub (`/`, footer, or category hub), include breadcrumbs back to `/`, link to `/install`, and carry concrete repo-verified technical content (zero thin doorway pages).
- **T-S10 · Inertia Shell Metadata:** Every Inertia page (including `/login`, `/register`, authenticated dashboard, and `Error`) must receive server-side `laravel::head::merge(...)` metadata so raw HTML never ships title-less.
