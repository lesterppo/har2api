# har2api — quota-free HAR → API engineer

Beyond kalil0321/reverse-api-engineer: no LLM, no quota. Deterministic
pipeline: HAR parse → endpoint clustering (templated paths) → JSON schema
inference from captured bodies → wall taxonomy (captcha/Cloudflare/
bot-wall/login/401/403/429) → **mandatory anonymous replay verification**
(route generated only if it returns real data outside the browser) →
secret gate → stdlib client generation.

Usage:
  python3 har2api.py analyze  recording.har [--host example.com]
  python3 har2api.py verify   recording.har [--host example.com]
  python3 har2api.py generate recording.har --name csge -o client.py

Proven 2026-12-25 on CSGE/ECCO/UEG/ESGE/ESPGHAN/AGA HARs: CSGE 12+
verified routes, generated client live-correct; ESGE menus/configuration/
layouts/pages verified; ECCO correctly yields zero API routes (SSR).
Tests 6/6. Limits: GET only generation; POST/CSRF routes classified
skipped, never replayed; auth routes classified BLOCKED, never circumvented.

Extension 2026-12-25: `probe-pagination` (page/offset/cursor/size-only
detection, page1-vs-page2 diff, totals extraction — CSGE guide/list
total 228 last_page 38, topic/news 131, consult/list 2386, all live)
and `openapi` (OpenAPI 3.1 spec with x-pagination, verified routes only).
Tests 8/8.
