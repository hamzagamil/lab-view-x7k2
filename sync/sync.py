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
    visits = {}
    all_accessions = set()
    for row in rows:
        all_accessions.add(row["AccessionNumber"])
        if row.get("IsReviewed") and row.get("URL2"):
            visits.setdefault(row["AccessionNumber"], []).append(row)
    print(f"reviewed visits: {len(visits)}")

    def vid(accession):
        return hmac.new(key, accession.encode(), hashlib.sha256).hexdigest()

    seen, pending = set(), set()
    if os.path.exists(STATE):
        st = json.load(open(STATE))
        seen = set(st.get("seen", [])); pending = set(st.get("pending", []))
    new = {a: rs for a, rs in visits.items() if vid(a) not in seen}
    if os.environ.get("FORCE_LATEST") == "1" and visits:
        def _vt(rs):
            best = ""
            for r in rs:
                v = (r.get("VisitTime") or "").split(" ")[0]
                parts = v.split("/")
                if len(parts) == 3:
                    v = f"{parts[2]}-{parts[1]}-{parts[0]}"
                best = max(best, v)
            return best
        latest = max(visits, key=lambda a: _vt(visits[a]))
        new = {latest: visits[latest]}
        print("force-latest: rebundling most recent reviewed visit")
    print(f"new visits: {len(new)}")
    # A brand-new visit with no reviewed report yet = results still pending.
    # Record it in "pending" so the checker can switch to frequent checks.
    for a in all_accessions:
        if a not in visits and vid(a) not in seen:
            pending.add(vid(a))
    pending -= {vid(a) for a in visits}
    print(f"pending visits: {len(pending)}")

    if os.environ.get("SEED") == "1":
        seen |= {vid(a) for a in all_accessions}
        pending = set()
        print("seeded baseline, no downloads")
    else:
        os.makedirs(INBOX, exist_ok=True)
        for accession, rs in new.items():
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                meta = {"visitTime": rs[0].get("VisitTime"), "accession": accession,
                        "tests": [r.get("TestService") for r in rs]}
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
            path = os.path.join(INBOX, vid(accession)[:16] + ".enc")
            with open(path, "w") as f:
                f.write(blob)
            seen.add(vid(accession))
            print(f"bundled new visit -> {path} ({len(rs)} reports)")

    os.makedirs("sync", exist_ok=True)
    with open(STATE, "w") as f:
        json.dump({"seen": sorted(seen), "pending": sorted(pending)}, f)


if __name__ == "__main__":
    main()
