#!/usr/bin/env python3
"""Weekly Cairo Lab sync (runs on GitHub Actions).

Logs in with LAB_USER/LAB_PASS secrets, lists visits via SearchResults,
and for any reviewed visit not seen before downloads its report PDFs,
bundles them, encrypts the bundle with LAB_KEY (AES-256-GCM, same key
as the doctor page), and writes sync/inbox/<hash>.enc for Muse to
decrypt, extract, and merge into the dashboard + doctor page.

Visit identity is stored only as HMAC hashes in sync/state.json.
Nothing sensitive is printed. SEED=1 records current visits as seen
without downloading (first-run baseline).
"""
import base64, hashlib, hmac, io, json, os, sys, urllib.request, urllib.parse, http.cookiejar, zipfile
from html.parser import HTMLParser
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE = "http://results.cairolab.com.eg"
LOGIN_URL = BASE + "/Login?Type=Individual"
STATE = "sync/state.json"
INBOX = "sync/inbox"


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__(); self.forms = []; self._form = None
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", ""), "id": a.get("id", ""),
                                         "type": (a.get("type") or "text").lower(), "value": a.get("value", "")})
    def handle_endtag(self, tag):
        if tag == "form": self._form = None


def main():
    user, password, key_b64 = os.environ.get("LAB_USER"), os.environ.get("LAB_PASS"), os.environ.get("LAB_KEY")
    if not user or not password or not key_b64:
        sys.exit("LAB_USER / LAB_PASS / LAB_KEY secrets are not all set.")
    key = base64.urlsafe_b64decode(key_b64.strip() + "=" * (-len(key_b64.strip()) % 4))
    if len(key) != 32:
        sys.exit("LAB_KEY does not decode to 32 bytes.")

    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    opener.addheaders = [("User-Agent", "Mozilla/5.0 (lab-sync)")]

    with opener.open(LOGIN_URL, timeout=30) as r:
        html = r.read().decode("utf-8", "replace")
    p = FormParser(); p.feed(html)
    form = next(f for f in p.forms if any("pass" in (i["name"] or i["id"]).lower() for i in f["inputs"]))
    data = {}
    for i in form["inputs"]:
        name = i["name"] or i["id"]
        if not name: continue
        lname = name.lower()
        if i["type"] == "hidden": data[name] = i["value"]
        elif "pass" in lname: data[name] = password
        elif any(k in lname for k in ("user", "name", "email")): data[name] = user
    action = urllib.parse.urljoin(LOGIN_URL, form["action"] or LOGIN_URL)
    req = urllib.request.Request(action, data=urllib.parse.urlencode(data).encode(), method="POST")
    with opener.open(req, timeout=30) as r:
        final = r.geturl(); r.read()
    if "login" in final.lower():
        sys.exit("Sign-in failed (still on login page).")
    print("signed in")

    payload = {"VisitDateFrom": None, "VisitDateTo": None, "AccessionNumberFrom": None,
               "AccessionNumberTo": None, "FileNo": None, "PatientName": None,
               "MaxRows": 500, "StartIndex": 0, "InsuranceID": None}
    req = urllib.request.Request(BASE + "/Result/SearchResults",
                                 data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    with opener.open(req, timeout=30) as r:
        rows = json.loads(r.read().decode("utf-8", "replace"))
    # Group every row by visit. A visit is COMPLETE only when every one of
    # its test rows is reviewed and has a report URL. Partial results keep
    # the visit in "pending" even after a first bundle is delivered, and a
    # new bundle is produced whenever the reviewed-row count grows.
    all_rows, reviewed = {}, {}
    for row in rows:
        a = row["AccessionNumber"]
        all_rows.setdefault(a, []).append(row)
        if row.get("IsReviewed") and row.get("URL2"):
            reviewed.setdefault(a, []).append(row)
    complete = {a for a, rs in all_rows.items() if len(reviewed.get(a, [])) == len(rs)}
    print(f"visits: {len(all_rows)} complete: {len(complete)}")

    def vid(accession):
        return hmac.new(key, accession.encode(), hashlib.sha256).hexdigest()

    def visit_date(rs):
        best = ""
        for r in rs:
            v = (r.get("VisitTime") or "").split(" ")[0]
            parts = v.split("/")
            if len(parts) == 3:
                v = f"{parts[2]}-{parts[1]}-{parts[0]}"
            best = max(best, v)
        return best

    seen, pending, counts = set(), set(), {}
    if os.path.exists(STATE):
        st = json.load(open(STATE))
        seen = set(st.get("seen", [])); pending = set(st.get("pending", []))
        counts = {k: int(v) for k, v in st.get("counts", {}).items()}
    if not counts and seen:
        # One-time migration: baseline delivered counts for known visits,
        # except the most recent one, which re-bundles once so any part
        # delivered before this logic existed is compared downstream.
        latest = max(all_rows, key=lambda a: visit_date(all_rows[a])) if all_rows else None
        for a in all_rows:
            if vid(a) in seen and a != latest:
                counts[vid(a)] = len(reviewed.get(a, []))
        print("migrated counts baseline")

    # Pending = every incomplete visit, partial or not started.
    pending = {vid(a) for a in all_rows if a not in complete}
    print(f"pending (incomplete) visits: {len(pending)}")

    def bundle(accession, rs):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            meta = {"visitTime": rs[0].get("VisitTime"), "accession": accession,
                    "tests": [r.get("TestService") for r in rs],
                    "complete": accession in complete,
                    "reviewedRows": len(rs), "totalRows": len(all_rows[accession])}
            z.writestr("meta.json", json.dumps(meta, ensure_ascii=False))
            for idx, row in enumerate(rs):
                qs = urllib.parse.urlparse(row["URL2"]).query
                pdf_url = BASE + "/Pages/Master/Report_pdfDownload.aspx?" + qs
                with opener.open(pdf_url, timeout=60) as r:
                    z.writestr(f"report-{idx}.pdf", r.read())
        iv = os.urandom(12)
        ct = AESGCM(key).encrypt(iv, buf.getvalue(), None)
        blob = json.dumps({"iv": base64.b64encode(iv).decode(),
                           "data": base64.b64encode(ct).decode()})
        os.makedirs(INBOX, exist_ok=True)
        path = os.path.join(INBOX, vid(accession)[:16] + ".enc")
        with open(path, "w") as f:
            f.write(blob)
        print(f"bundled visit -> {path} ({len(rs)}/{len(all_rows[accession])} reports, complete={accession in complete})")

    if os.environ.get("SEED") == "1":
        seen = {vid(a) for a in complete}
        counts = {vid(a): len(reviewed.get(a, [])) for a in all_rows}
        print("seeded baseline, no downloads")
    elif os.environ.get("FORCE_LATEST") == "1" and reviewed:
        latest = max(reviewed, key=lambda a: visit_date(all_rows[a]))
        bundle(latest, reviewed[latest])
        counts[vid(latest)] = len(reviewed[latest])
    else:
        for a, rs in reviewed.items():
            if len(rs) > counts.get(vid(a), 0):
                bundle(a, rs)
                counts[vid(a)] = len(rs)
    seen = {vid(a) for a in complete if counts.get(vid(a), 0) >= len(all_rows[a])}

    os.makedirs("sync", exist_ok=True)
    with open(STATE, "w") as f:
        json.dump({"seen": sorted(seen), "pending": sorted(pending),
                   "counts": counts}, f)


if __name__ == "__main__":
    main()
