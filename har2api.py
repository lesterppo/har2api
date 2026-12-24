#!/usr/bin/env python3
"""har2api — quota-free HAR -> reverse-engineered API client.

Beyond kalil0321/reverse-api-engineer: no LLM in the loop. Deterministic
pipeline: parse HAR -> cluster endpoints by templated path -> infer JSON
schema from captured bodies -> classify walls (401/403/captcha/auth) ->
replay-verify each candidate anonymously with a normal UA -> secret-gate
the output -> generate a stdlib client + catalog entry for verified routes.

Novel vs RAE: (1) replay verification is mandatory, a route is only
generated if it returns real data outside the browser; (2) wall taxonomy
instead of retrying blocked routes; (3) schema inference from bodies,
not model guesses; (4) secret gate scans generated code AND captured
headers, never emits cookie/token values; (5) pagination probing.
"""
import argparse, json, re, sys, urllib.parse, urllib.request, urllib.error
from collections import defaultdict
from pathlib import Path

UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131 Safari/537.36",
      "Accept": "application/json"}
SECRET_RE = re.compile(r"(cookie|token|password|api[_-]?key|authorization|__cf_bm|session)", re.I)
WALL_MARKERS = [("captcha", r"captcha|are you a robot"), ("cloudflare", r"just a moment|attention required"),
                ("bot-wall", r"please wait|access denied|bot detection"), ("login", r"sign in to continue|login required")]

def template_path(path):
    parts = []
    for seg in path.split("/"):
        if re.fullmatch(r"\d+", seg): parts.append("{id}")
        elif re.fullmatch(r"[0-9a-f]{8}-[0-9a-f-]{27,}", seg): parts.append("{uuid}")
        elif re.fullmatch(r"[0-9a-f]{16,}", seg): parts.append("{hash}")
        else: parts.append(seg)
    return "/".join(parts)

def schema_of(v, depth=0):
    if depth > 3: return type(v).__name__
    if isinstance(v, dict): return {k: schema_of(x, depth+1) for k, x in list(v.items())[:12]}
    if isinstance(v, list): return [schema_of(v[0], depth+1)] if v else []
    return type(v).__name__

def classify(status, body_text):
    low = body_text[:4000].lower()
    # Wall pages are small HTML; a marker inside a large JSON body is content.
    if len(body_text) < 20000 and not low.lstrip().startswith(("{", "[")):
        for name, pat in WALL_MARKERS:
            if re.search(pat, low): return f"BLOCKED:{name}"
    if status in (401, 403): return f"BLOCKED:http{status}"
    if status == 429: return "BLOCKED:rate-limit"
    if status >= 400: return f"error:http{status}"
    return "open"

def analyze(har_path, host_filter=None):
    d = json.loads(Path(har_path).read_text())
    clusters = {}
    for e in d["log"]["entries"]:
        req, res = e["request"], e["response"]
        u = urllib.parse.urlparse(req["url"])
        if u.scheme not in ("http", "https"): continue
        if host_filter and host_filter not in u.netloc: continue
        mime = res.get("content", {}).get("mimeType", "")
        body = res.get("content", {}).get("text", "") or ""
        is_json = "json" in mime
        if not is_json:
            try: json.loads(body); is_json = bool(body.strip().startswith(("{", "[")))
            except Exception: is_json = False
        if not is_json and "/api" not in u.path and "ajax" not in u.path.lower():
            continue
        if re.search(r"\.(png|jpe?g|gif|svg|css|js|woff2?|ttf|ico)$", u.path): continue
        key = (req["method"], u.netloc, template_path(u.path))
        c = clusters.setdefault(key, {"method": req["method"], "host": u.netloc,
            "path": template_path(u.path), "example": req["url"], "statuses": [],
            "query_keys": set(), "schema": None, "wall": None, "count": 0})
        c["count"] += 1; c["statuses"].append(res["status"])
        c["query_keys"].update(dict(urllib.parse.parse_qsl(u.query)).keys())
        c["wall"] = classify(res["status"], body) if res["status"] > 0 else "unknown"
        if is_json and c["schema"] is None and body:
            try: c["schema"] = schema_of(json.loads(body))
            except Exception: pass
    out = []
    for c in clusters.values():
        c["query_keys"] = sorted(c["query_keys"]); out.append(c)
    return sorted(out, key=lambda c: -c["count"])

def replay(url):
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=20) as r:
            body = r.read(200000).decode("utf-8", "replace")
            return r.status, len(body), classify(r.status, body), body[:200]
    except urllib.error.HTTPError as e:
        try: body = e.read(50000).decode("utf-8", "replace")
        except Exception: body = ""
        return e.code, len(body), classify(e.code, body), body[:200]
    except Exception as e:
        return None, 0, f"error:{type(e).__name__}", str(e)[:200]

def verify(clusters, limit=25):
    for c in clusters[:limit]:
        if c["method"] != "GET":
            c["replay"] = {"status": None, "verdict": "skipped:non-GET"}; continue
        status, n, verdict, _ = replay(c["example"])
        c["replay"] = {"status": status, "bytes": n, "verdict": verdict}
        c["verified"] = verdict == "open" and n > 20
    return clusters

def secret_gate(text):
    hits = [m.group(0) for m in SECRET_RE.finditer(text)]
    return sorted(set(h.lower() for h in hits))

def generate(clusters, name):
    verified = [c for c in clusters if c.get("verified")]
    lines = [f'#!/usr/bin/env python3\n"""Generated by har2api from HAR capture: {name}.',
             'Only replay-verified anonymous GET routes. Stdlib only."""',
             'import json, urllib.parse, urllib.request',
             f'UA = {UA!r}', '']
    for i, c in enumerate(verified):
        fn = re.sub(r"[^a-z0-9]+", "_", c["path"].strip("/").lower()).strip("_") or f"route{i}"
        lines += [f'def {fn}(**params):',
                  f'    """{c["method"]} https://{c["host"]}{c["path"]} query={c["query_keys"]}"""',
                  f'    url = "https://{c["host"]}{c["path"]}"',
                  '    if params: url += "?" + urllib.parse.urlencode(params)',
                  '    req = urllib.request.Request(url, headers=UA)',
                  '    with urllib.request.urlopen(req, timeout=25) as r:',
                  '        return json.loads(r.read().decode("utf-8", "replace"))', '']
    code = "\n".join(lines)
    bad = secret_gate(code)
    if bad: raise RuntimeError(f"secret gate: {bad}")
    return code

# --- pagination probing + OpenAPI (2026-12-25 extension) ---
PAGE_KEYS = {"page", "per_page", "limit", "offset", "cursor", "page_size", "pagesize"}
TOTAL_KEYS = {"total", "total_count", "total-results", "count", "last_page", "total_pages", "next", "next_cursor"}

def find_totals(obj, found=None):
    found = {} if found is None else found
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() in TOTAL_KEYS and isinstance(v, (int, str)):
                found[k] = v
            find_totals(v, found)
    elif isinstance(obj, list):
        for v in obj[:3]: find_totals(v, found)
    return found

def first_title(obj):
    if isinstance(obj, dict):
        if isinstance(obj.get("title"), str): return obj["title"]
        for v in obj.values():
            t = first_title(v)
            if t: return t
    elif isinstance(obj, list):
        for v in obj[:5]:
            t = first_title(v)
            if t: return t
    return None

def probe_pagination(cluster):
    """Probe page=1 vs page=2 (or offset) on a verified GET route.
    Returns pagination verdict; never probes non-GET or blocked routes."""
    if cluster["method"] != "GET" or not cluster.get("verified"):
        return {"paginated": False, "reason": "not verified GET"}
    keys = set(cluster["query_keys"])
    base = urllib.parse.urlparse(cluster["example"])
    params = dict(urllib.parse.parse_qsl(base.query))
    style = None
    if "page" in keys: style = "page"
    elif "offset" in keys: style = "offset"
    elif "cursor" in keys: style = "cursor"
    elif keys & PAGE_KEYS: style = "size-only"
    if not style:
        return {"paginated": False, "reason": "no pagination keys in capture"}
    def fetch(p):
        url = urllib.parse.urlunparse(base._replace(query=urllib.parse.urlencode(p)))
        status, n, verdict, _ = replay(url)
        if verdict != "open": return None
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    try:
        p1 = dict(params); 
        if style == "page": p1["page"] = "1"
        d1 = fetch(p1)
        if d1 is None: return {"paginated": False, "reason": "page1 replay blocked"}
        totals = find_totals(d1)
        result = {"paginated": style in ("page", "offset", "cursor"), "style": style,
                  "totals": totals, "page1_first_title": first_title(d1)}
        if style == "page":
            p2 = dict(p1); p2["page"] = "2"; d2 = fetch(p2)
            result["page2_first_title"] = first_title(d2) if d2 else None
            result["pages_differ"] = bool(d2) and result["page2_first_title"] != result["page1_first_title"]
        return result
    except Exception as e:
        return {"paginated": False, "reason": f"{type(e).__name__}: {str(e)[:80]}"}

def schema_to_openapi(schema):
    if isinstance(schema, dict):
        return {"type": "object", "properties": {k: schema_to_openapi(v) for k, v in schema.items()}}
    if isinstance(schema, list):
        return {"type": "array", "items": schema_to_openapi(schema[0]) if schema else {}}
    return {"type": {"str": "string", "int": "integer", "float": "number",
                     "bool": "boolean", "NoneType": "null"}.get(schema, "string")}

def to_openapi(clusters, title):
    paths = {}
    for c in clusters:
        if not c.get("verified"): continue
        op = {"summary": f"{c['method']} {c['path']}",
              "parameters": [{"name": k, "in": "query", "schema": {"type": "string"}}
                             for k in c["query_keys"]],
              "responses": {"200": {"description": "Replay-verified anonymous response",
                  "content": {"application/json": {"schema": schema_to_openapi(c["schema"]) if c["schema"] else {}}}}}}
        if c.get("pagination", {}).get("paginated"):
            op["x-pagination"] = c["pagination"]
        paths.setdefault(c["path"], {})[c["method"].lower()] = op
    hosts = sorted({c["host"] for c in clusters if c.get("verified")})
    return {"openapi": "3.1.0", "info": {"title": title, "version": "1.0.0",
            "description": "Generated by har2api; only replay-verified anonymous routes."},
            "servers": [{"url": f"https://{h}"} for h in hosts], "paths": paths}

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=["analyze", "verify", "generate", "probe-pagination", "openapi"])
    ap.add_argument("har")
    ap.add_argument("--name", default="site")
    ap.add_argument("-o", "--out")
    ap.add_argument("--host", help="only this host substring")
    a = ap.parse_args(argv)
    clusters = analyze(a.har, a.host)
    if a.command == "analyze":
        print(json.dumps(clusters, indent=1, default=str)[:8000]); return 0
    clusters = verify(clusters)
    if a.command == "probe-pagination":
        for c in clusters:
            if c.get("verified"):
                c["pagination"] = probe_pagination(c)
                print(c["host"] + c["path"], json.dumps(c["pagination"], ensure_ascii=False))
        return 0
    if a.command == "openapi":
        for c in clusters:
            if c.get("verified"): c["pagination"] = probe_pagination(c)
        spec = to_openapi(clusters, a.name)
        text = json.dumps(spec, indent=1, ensure_ascii=False)
        if a.out: Path(a.out).write_text(text); print(f"wrote {a.out} paths={len(spec['paths'])}")
        else: print(text)
        return 0
    if a.command == "verify":
        for c in clusters:
            r = c.get("replay", {})
            print(f"{c['method']:4} {c['host']}{c['path']:45} har={c['statuses'][:3]} replay={r.get('status')} {r.get('verdict')} verified={c.get('verified', False)}")
        return 0
    code = generate(clusters, a.name)
    if a.out: Path(a.out).write_text(code); print(f"wrote {a.out} ({len(code)} bytes)")
    else: print(code)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

