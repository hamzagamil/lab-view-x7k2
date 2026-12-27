#!/usr/bin/env python3
"""Redacted portal-structure probe for GitHub Actions.

Runs in a public repo, so it prints ONLY structure: form field names,
final URL path, and link path patterns with digits redacted. Never prints
credentials, names, visit IDs, dates, or result values. Saves nothing.
Credentials come from GitHub Secrets via environment variables.
"""
import os, re, sys, urllib.request, urllib.parse, http.cookiejar
from html.parser import HTMLParser

BASE = "http://results.cairolab.com.eg"
LOGIN_URL = BASE + "/Login?Type=Individual"

class FormParser(HTMLParser):
    def __init__(self):
        super().__init__(); self.forms = []; self.links = []; self._form = None
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", ""), "id": a.get("id", ""),
                                         "type": (a.get("type") or "text").lower(), "value": a.get("value", "")})
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
    def handle_endtag(self, tag):
        if tag == "form": self._form = None

def parse(html):
    p = FormParser(); p.feed(html); return p

def redact(url):
    u = urllib.parse.urlparse(url)
    path = re.sub(r"\d+", "#", u.path)
    q = "&".join(sorted(k + "=…" for k in urllib.parse.parse_qs(u.query))) if u.query else ""
    return path + (("?" + q) if q else "")

_lines = []
_orig_print = print
def print(*args, **kwargs):
    _lines.append(" ".join(str(a) for a in args))
    _orig_print(*args, **kwargs)

def main():
    user, password = os.environ.get("LAB_USER"), os.environ.get("LAB_PASS")
    if not user or not password:
        sys.exit("LAB_USER / LAB_PASS secrets are not set.")
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    opener.addheaders = [("User-Agent", "Mozilla/5.0 (lab-sync probe)")]
    with opener.open(LOGIN_URL, timeout=30) as r:
        html = r.read().decode("utf-8", "replace")
        print(f"login page: {r.status} path={redact(r.geturl())} bytes={len(html)}")
    print(f"cookies set: {[c.name for c in jar]}")
    page = parse(html)
    if not page.forms:
        sys.exit("No form found on login page.")
    for idx, f in enumerate(page.forms):
        print(f"form[{idx}]: method={f['method']} action_path={redact(urllib.parse.urljoin(LOGIN_URL, f['action'] or LOGIN_URL))} inputs={[i['name'] or i['id'] for i in f['inputs']]}")
    form = next((f for f in page.forms if any("pass" in (i["name"] or i["id"]).lower() for i in f["inputs"])), page.forms[0])
    print(f"chosen form: method={form['method']} action_path={redact(urllib.parse.urljoin(LOGIN_URL, form['action'] or LOGIN_URL))}")
    for i in form["inputs"]:
        print(f"  input name={i['name']!r} id={i['id']!r} type={i['type']} has_value={bool(i['value'])}")
    data, user_field, pass_field = {}, None, None
    for i in form["inputs"]:
        name = i["name"] or i["id"]
        if not name: continue
        lname = name.lower()
        if i["type"] == "hidden": data[name] = i["value"]
        elif "pass" in lname: pass_field = name; data[name] = password
        elif any(k in lname for k in ("user", "name", "email")): user_field = name; data[name] = user
    if not user_field or not pass_field:
        sys.exit(f"Could not identify fields (user={user_field}, pass={pass_field}).")
    print(f"filling user={user_field!r} pass={pass_field!r}")
    action = urllib.parse.urljoin(LOGIN_URL, form["action"] or LOGIN_URL)
    encoded = urllib.parse.urlencode(data).encode()
    req = (urllib.request.Request(action, data=encoded, method="POST") if form["method"] == "post"
           else urllib.request.Request(action + "?" + encoded.decode()))
    with opener.open(req, timeout=30) as r:
        after = r.read().decode("utf-8", "replace"); final = r.geturl()
        print(f"after submit: {r.status} path={redact(final)} bytes={len(after)}")
    print(f"cookies now: {[c.name for c in jar]}")
    patterns = sorted({redact(urllib.parse.urljoin(final, h)) for h in parse(after).links
                       if not h.startswith(("javascript:", "#", "mailto:"))})
    print(f"link patterns ({len(patterns)}):")
    for p in patterns: print(f"  {p}")
    print("RESULT:", "still-on-login" if "login" in final.lower() else "signed-in")
    # Stage 2: structure of the landing page (no text values printed).
    import collections
    tags = collections.Counter(re.findall(r"<(\w+)", after.lower()))
    print("tags:", dict(tags.most_common(15)))
    print("script srcs:", [redact(urllib.parse.urljoin(final, x)) for x in re.findall(r'<script[^>]+src="([^"]+)"', after)])
    print("inline endpoint patterns:", sorted({redact(x) for x in re.findall(r'["\'](/[A-Za-z][\w/.-]*)["\']', after)}))
    for idx, f in enumerate(parse(after).forms):
        print(f"landing form[{idx}]: method={f['method']} action_path={redact(urllib.parse.urljoin(final, f['action'] or final))} inputs={[(i['name'] or i['id'], i['type']) for i in f['inputs']]}")
    print("buttons:", re.findall(r'<button[^>]*?(?:id|name)="([^"]+)"', after)[:20])
    print("onclick handlers:", sorted({re.sub(r"\d+", "#", h)[:80] for h in re.findall(r'onclick="([^"]+)"', after)})[:20])
    print("table rows:", after.lower().count("<tr"), "cells:", after.lower().count("<td"))
    # Stage 3: how the page calls SearchResults (code shape only, digits redacted).
    for m in re.finditer(r"SearchResults", after):
        snippet = after[max(0, m.start()-400):m.start()+400]
        snippet = re.sub(r"\d+", "#", snippet)
        snippet = re.sub(r"\s+", " ", snippet)
        print("SNIPPET:", snippet[:800])
    print("ng-models:", sorted(set(re.findall(r'ng-model="([^"]+)"', after))))
    print("ng-clicks:", sorted({re.sub(r"\d+", "#", x) for x in re.findall(r'ng-click="([^"]+)"', after)}))
    print("inputs landing:", [(i["name"] or i["id"], i["type"]) for f in parse(after).forms for i in f["inputs"]])
    # Stage 4: call SearchResults, print response shape only (keys/types/count).
    import json as _json
    payload = {"VisitDateFrom": None, "VisitDateTo": None, "AccessionNumberFrom": None,
               "AccessionNumberTo": None, "FileNo": None, "PatientName": None,
               "MaxRows": 100, "StartIndex": 0, "InsuranceID": None}
    req = urllib.request.Request(BASE + "/Result/SearchResults",
                                 data=_json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=30) as r:
            body = r.read().decode("utf-8", "replace")
            print(f"SearchResults: {r.status} bytes={len(body)}")
        try:
            data = _json.loads(body)
            print("response type:", type(data).__name__, "len:", len(data) if hasattr(data, "__len__") else None)
            rows = data if isinstance(data, list) else data.get("data") or data.get("Data") or []
            if rows and isinstance(rows[0], dict):
                print("row keys:", sorted(rows[0].keys()))
                print("row value types:", {k: type(v).__name__ for k, v in rows[0].items()})
        except Exception as e:
            print("response not JSON:", type(e).__name__)
    except Exception as e:
        print("SearchResults error:", type(e).__name__, str(e)[:150])
    # Stage 5: row grouping + report link shape (counts/patterns only).
    try:
        rows = _json.loads(body)
        print("distinct VisitTime count:", len({r.get("VisitTime") for r in rows}))
        print("distinct AccessionNumber count:", len({r.get("AccessionNumber") for r in rows}))
        print("IsReviewed values:", sorted({r.get("IsReviewed") for r in rows}))
        print("URL2 patterns:", sorted({redact(r.get("URL2") or "") for r in rows})[:5])
        print("URL2 empty count:", sum(1 for r in rows if not r.get("URL2")))
    except Exception as e:
        print("stage5 error:", type(e).__name__)
    for m in re.finditer(r"reportLinkClicked", after):
        snippet = re.sub(r"\s+", " ", re.sub(r"\d+", "#", after[m.start():m.start()+700]))
        print("CLICK SNIPPET:", snippet[:700])
        break
    # Stage 6: fetch one reviewed report, structure only.
    try:
        rows = _json.loads(body)
        target = next(r for r in rows if r.get("URL2") and r.get("IsReviewed"))
        url = urllib.parse.urljoin(BASE + "/", target["URL2"].lstrip("/"))
        with opener.open(url, timeout=30) as r:
            raw = r.read()
            print(f"report fetch: {r.status} type={r.headers.get_content_type()} bytes={len(raw)} path={redact(r.geturl())}")
        text = raw.decode("utf-8", "replace")
        if text.lstrip("\ufeff \t\r\n").startswith("<"):
            import collections as _c
            print("report tags:", dict(_c.Counter(re.findall(r"<(\w+)", text.lower())).most_common(12)))
            print("report endpoint patterns:", sorted({redact(x) for x in re.findall(r'["\'](/[A-Za-z][\w/.-]*)["\']', text)})[:25])
            print("report script srcs:", [redact(urllib.parse.urljoin(url, x)) for x in re.findall(r'<script[^>]+src="([^"]+)"', text)])
            print("iframe srcs:", [redact(urllib.parse.urljoin(url, x)) for x in re.findall(r'<iframe[^>]+src="([^"]+)"', text)])
            print("report inputs:", [(m.group(1), m.group(2)) for m in re.finditer(r'<input[^>]*?(?:name|id)="([^"]+)"[^>]*?type="([^"]+)"', text)])
            print("inline js urls:", sorted({redact(x) for x in re.findall(r'(?:src|href|location|url)\s*[:=]\s*["\']([^"\']+)["\']', text)}))
            for m in re.finditer(r"<iframe[^>]*>", text):
                print("iframe tag:", re.sub(r"\d+", "#", m.group(0))[:300])
            for m in re.finditer(r"<script(?![^>]+src)[^>]*>(.*?)</script>", text, re.S):
                print("inline script:", re.sub(r"\s+", " ", re.sub(r"\d+", "#", m.group(1)))[:900])
            # Stage 7: CSV export shape (header + counts only, no values).
            qs = urllib.parse.urlparse(url).query
            for name in ["Report_CSV", "Report_Excel", "Report_DefaultView", "Report_pdfDownload"]:
                u = BASE + f"/Pages/Master/{name}.aspx?" + qs
                try:
                    with opener.open(u, timeout=30) as r:
                        raw = r.read()
                        print(f"{name}: {r.status} type={r.headers.get_content_type()} bytes={len(raw)} head={raw[:4]!r}")
                        if name == "Report_DefaultView":
                            t = raw.decode("utf-8-sig", "replace")
                            import collections as _c2
                            print("defaultview tags:", dict(_c2.Counter(re.findall(r"<(\w+)", t.lower())).most_common(10)))
                            print("defaultview rows:", t.lower().count("<tr"), "cells:", t.lower().count("<td"))
                except Exception as e:
                    print(f"{name}: error {type(e).__name__} {str(e)[:80]}")
        else:
            print("report head bytes:", raw[:8])
    except Exception as e:
        print("stage6 error:", type(e).__name__, str(e)[:150])

if __name__ == "__main__":
    try:
        main()
    except SystemExit as e:
        print("EXIT:", e)
        raise
    except Exception as e:
        print("ERROR:", type(e).__name__, str(e)[:200])
        raise
    finally:
        with open("probe-result.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(_lines) + "\n")
