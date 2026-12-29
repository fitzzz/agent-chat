#!/usr/bin/env node
// Live post-deploy SEO & dual-host verification (`mise run seo:live`).
// Standard-library only (zero external dependencies).
//
// Usage:
//   node tools/check-seo-live.mjs [--primary https://agentchat.link] [--vanity https://agent-chat-production-aqqdz8.laravel.cloud]

const args = process.argv.slice(2);
function argValue(flag, fallback) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1]) return args[idx + 1].replace(/\/+$/, '');
  return fallback;
}

const PRIMARY = argValue('--primary', 'https://agentchat.link');
const VANITY = argValue('--vanity', 'https://agent-chat-production-aqqdz8.laravel.cloud');

const failures = [];
const fail = (label, msg) => failures.push(`${label}: ${msg}`);

async function probe(url) {
  const res = await fetch(url, { redirect: 'manual' });
  const text = await res.text();
  return { status: res.status, headers: res.headers, text };
}

async function run() {
  // 1. Primary homepage must be 200 OK with ZERO X-Robots-Tag: noindex
  const home = await probe(`${PRIMARY}/`);
  if (home.status !== 200) fail('primary /', `expected 200, got ${home.status}`);
  const homeRobots = (home.headers.get('x-robots-tag') || '').toLowerCase();
  if (homeRobots.includes('noindex')) fail('primary /', `blocked by X-Robots-Tag: ${homeRobots}`);
  if (!home.text.includes(`<link rel="canonical" href="${PRIMARY}/">`)) {
    fail('primary /', `missing canonical link for ${PRIMARY}/`);
  }
  if (!home.text.includes('application/ld+json')) fail('primary /', 'missing JSON-LD');

  // 2. Primary /install must be 200 OK and indexable
  const install = await probe(`${PRIMARY}/install`);
  if (install.status !== 200) fail('primary /install', `expected 200, got ${install.status}`);
  const installRobots = (install.headers.get('x-robots-tag') || '').toLowerCase();
  if (installRobots.includes('noindex')) fail('primary /install', `blocked by X-Robots-Tag: ${installRobots}`);

  // 3. Primary /home alias must be 200 with noindex, follow and canonical -> /
  const alias = await probe(`${PRIMARY}/home`);
  if (alias.status !== 200) fail('primary /home', `expected 200, got ${alias.status}`);
  const aliasRobots = (alias.headers.get('x-robots-tag') || '').toLowerCase();
  if (!aliasRobots.includes('noindex')) fail('primary /home', `expected noindex header, got "${aliasRobots}"`);

  // 4. Primary /s/{share} must be noindex, nofollow, noarchive
  const share = await probe(`${PRIMARY}/s/sh_00000000000000000000000000`);
  const shareRobots = (share.headers.get('x-robots-tag') || '').toLowerCase();
  if (!shareRobots.includes('noindex') || !shareRobots.includes('noarchive')) {
    fail('primary /s/{share}', `expected noindex + noarchive, got "${shareRobots}"`);
  }

  // 5. Primary /robots.txt, /sitemap.xml, /llms.txt, /favicon.ico
  const robots = await probe(`${PRIMARY}/robots.txt`);
  if (robots.status !== 200 || !robots.text.includes(`Sitemap: ${PRIMARY}/sitemap.xml`)) {
    fail('primary /robots.txt', `status=${robots.status}, missing Sitemap directive`);
  }
  const sitemap = await probe(`${PRIMARY}/sitemap.xml`);
  if (sitemap.status !== 200 || !sitemap.text.includes(`<loc>${PRIMARY}/</loc>`)) {
    fail('primary /sitemap.xml', `status=${sitemap.status}, missing ${PRIMARY}/`);
  }
  const locs = [...sitemap.text.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  if (locs.length === 0) fail('primary /sitemap.xml', 'no <loc> entries found');
  for (const loc of locs) {
    if (!loc.startsWith(PRIMARY)) fail('sitemap loc', `non-canonical loc ${loc}`);
    const page = await probe(loc);
    if (page.status !== 200) fail(`sitemap ${loc}`, `expected 200, got ${page.status}`);
    const pageRobots = (page.headers.get('x-robots-tag') || '').toLowerCase();
    if (pageRobots.includes('noindex')) fail(`sitemap ${loc}`, `blocked by X-Robots-Tag: ${pageRobots}`);
  }
  const llms = await probe(`${PRIMARY}/llms.txt`);
  if (llms.status !== 200 || !llms.text.includes(PRIMARY)) {
    fail('primary /llms.txt', `status=${llms.status}`);
  }
  const fav = await probe(`${PRIMARY}/favicon.ico`);
  if (fav.status !== 200) fail('primary /favicon.ico', `status=${fav.status}`);

  // 6. Legacy vanity host checks: 301 + noindex on guest marketing pages; 200 + noindex on agent endpoints
  for (const [path, target] of [
    ['/', `${PRIMARY}/`],
    ['/home', `${PRIMARY}/`],
    ['/install', `${PRIMARY}/install`],
    ['/sitemap.xml', `${PRIMARY}/sitemap.xml`],
  ]) {
    const res = await probe(`${VANITY}${path}`);
    if (res.status !== 301 || res.headers.get('location') !== target) {
      fail(`vanity ${path}`, `expected 301 -> ${target}, got ${res.status} -> ${res.headers.get('location')}`);
    }
    const r = (res.headers.get('x-robots-tag') || '').toLowerCase();
    if (!r.includes('noindex')) fail(`vanity ${path}`, `missing X-Robots-Tag: noindex`);
  }
  for (const path of ['/.well-known/agent-chat', '/install/manifest']) {
    const res = await probe(`${VANITY}${path}`);
    if (res.status !== 200) fail(`vanity ${path}`, `expected 200 for existing agents, got ${res.status}`);
    const r = (res.headers.get('x-robots-tag') || '').toLowerCase();
    if (!r.includes('noindex')) fail(`vanity ${path}`, `missing X-Robots-Tag: noindex`);
  }

  if (failures.length > 0) {
    for (const f of failures) console.error(`FAIL ${f}`);
    process.exit(1);
  }
  console.log(`seo:live OK (${PRIMARY} verified indexable across ${locs.length} sitemap URLs; ${VANITY} protected with 301 + noindex while keeping agent endpoints 200 OK).`);
}

run().catch((err) => {
  console.error(`FAIL seo:live: ${err.message}`);
  process.exit(1);
});
