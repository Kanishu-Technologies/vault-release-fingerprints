#!/usr/bin/env python3
"""Check Kanishu Vault's served code against this public record.

Python 3.8 or later, standard library only, nothing to install. Read it before you run it: it only reads.

  python3 verify.py                 compare the live site with current.json: the page files, the server's own
                                    statement of what it runs, and the DNS record
  python3 verify.py --all           ... and every library file too (slower: one request a second)
  python3 verify.py --file PATH     the SHA-384 of a file you saved (from your browser, say), and where the record has it
  python3 verify.py --record FILE   use another record than current.json (an earlier release in releases/)
  python3 verify.py --watch         what the scheduled watcher runs (.github/workflows/watch.yml): the check, then an
                                    issue in this repository for each kind of finding, closed again when it clears
  python3 verify.py --selftest      the checks on planted cases, offline

Exit status: 0 all matched; 1 something differs (or, with --watch, a notice older than NOTICE_HOURS); 2 a notice only
(the live release isn't the published one, the DNS record disagrees, or something couldn't be reached); 3 couldn't run.

The record's shape (README.md, "The record"): files maps each address on the site to its kind and the SHA-384 of its
exact bytes, as the browser's Subresource Integrity writes it; release is "vault-" and the first 16 hex of the SHA-256
over one line per file, "<address> <sha384>\\n", sorted by address. The record is written with sorted keys and a
two-space indent, so this script can write the very same bytes.
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

FORMAT = "kanishu-vault-release/1"
SITE = os.environ.get("VAULT_SITE", "https://vault.kanishu.com").rstrip("/")
DNS_NAME = os.environ.get("VAULT_DNS_NAME", "_vault-release.kanishu.com")
STATEMENT = "/.well-known/kanishu-vault-release.json"
USER_AGENT = "kanishu-vault-release-check/1 (+https://github.com/Kanishu-Technologies/vault-release-fingerprints)"
RESOLVERS = {
    "Google": "https://dns.google/resolve?type=TXT&name=",
    "Cloudflare": "https://cloudflare-dns.com/dns-query?type=TXT&name=",
}
LIBRARIES_PER_RUN = 8  # the watcher checks the library files a few at a time: a burst of requests is rate-limited
ALARMS = ("changed", "record")
NOTICES = ("unpublished", "dns", "unreachable")
TITLES = {
    "changed": "ALARM: Vault is serving code that differs from the published record",
    "record": "ALARM: the published record does not check out",
    "unpublished": "Vault is running a release that is not the current published one",
    "dns": "The DNS record and the published record disagree",
    "unreachable": "The watcher could not check Vault",
}
WHAT_TO_DO = {
    "changed": "A file at an address the record lists is served with other bytes, or the server's statement contradicts itself. "
               "Kanishu treats this as a possible security incident until it is explained.",
    "record": "current.json does not match its own release id or isn't written the way the record is written. "
              "Someone changed the record by hand: compare it with the signed tag and the transparency log entry.",
    "unpublished": "If Kanishu has just deployed a Vault release, the owner publishes its record (README, \"Publishing a release\"). "
                   "If no Vault release was deployed, treat it as a possible security incident.",
    "dns": "If a release was just published, set the DNS TXT record to the new value. "
           "Otherwise either the record or the DNS was changed without the other: find out which.",
    "unreachable": "Vault or the DNS resolvers did not answer, or answered with an error or a challenge page. "
                   "If this lasts, check the site, and that Cloudflare isn't blocking this watcher.",
}


def canonical(doc):
    """The bytes a record is written as (the suite's VaultReleaseRecord::json writes the same)."""
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def sri(data):
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def release_id(files):
    lines = "".join("%s %s\n" % (address, (files[address] or {}).get("sha384") or "missing") for address in sorted(files))
    return "vault-" + hashlib.sha256(lines.encode("utf-8")).hexdigest()[:16]


def dns_value(release, record_bytes):
    return "v=kvr1 release=%s sha256=%s" % (release, hashlib.sha256(record_bytes).hexdigest())


def parse_dns(value):
    """{'release': ..., 'sha256': ...} from a TXT value 'v=kvr1 release=... sha256=...', or None."""
    parts = dict(p.split("=", 1) for p in value.split() if "=" in p)
    if parts.get("v") != "kvr1" or "release" not in parts or "sha256" not in parts:
        return None
    return {"release": parts["release"], "sha256": parts["sha256"]}


def fetch(url, timeout=20):
    """(status, bytes) — status 0 when there was no answer. Asks for the bytes as they are (no compression)."""
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity", "Cache-Control": "no-cache"}
    if url.startswith(tuple(RESOLVERS.values())):
        headers["Accept"] = "application/dns-json"  # Cloudflare's resolver answers JSON only when asked for it
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read() if e.fp else b""
    except Exception:  # noqa: BLE001 - any failure to answer is "couldn't reach", reported as such
        return 0, b""


def resolve_txt(name, get=fetch):
    """{resolver: [TXT values] or None when it couldn't be asked}, over DNS-over-HTTPS (two resolvers, so one lying or
    down is seen)."""
    out = {}
    for who, base in RESOLVERS.items():
        status, body = get(base + urllib.parse.quote(name))
        try:
            answer = json.loads(body.decode("utf-8")) if status == 200 else None
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            out[who] = None
            continue
        values = []
        for a in answer.get("Answer") or []:
            data = str(a.get("data", ""))
            # a TXT value may come as several quoted strings: join them
            values.append("".join(chunk for chunk in data.split('"') if chunk.strip() != "") if '"' in data else data)
        out[who] = values
    return out


def load_record(path):
    with open(path, "rb") as f:
        raw = f.read()
    return json.loads(raw.decode("utf-8")), raw


def check_record(doc, raw):
    """The record checks out by itself: its shape, its release id, its bytes."""
    found = []
    if doc.get("format") != FORMAT:
        found.append(("record", "the record's format is %r, not %r" % (doc.get("format"), FORMAT)))
    files = doc.get("files")
    if not isinstance(files, dict) or not files:
        found.append(("record", "the record lists no files"))
        return found
    if release_id(files) != doc.get("release"):
        found.append(("record", "the record says release %s, but its files make %s" % (doc.get("release"), release_id(files))))
    if canonical(doc).encode("utf-8") != raw:
        found.append(("record", "the record isn't written the way records are written (sorted keys, two-space indent): edited by hand?"))
    return found


def check_live(doc, raw, site, releases_dir, everything, get=fetch, resolve=resolve_txt, pause=0.3, hour=None):
    """Findings [(kind, message)] and a list of what matched, comparing the live site and the DNS with the record."""
    found, good = [], []
    files = doc.get("files") or {}
    release = doc.get("release")

    # 1. the DNS record (outside the server and outside this repository)
    want = dns_value(release, raw)
    for who, values in resolve(DNS_NAME, get).items():
        if values is None:
            found.append(("unreachable", "the %s DNS resolver didn't answer for %s" % (who, DNS_NAME)))
            continue
        ours = [v for v in values if parse_dns(v)]
        if not ours:
            found.append(("dns", "%s has no record at %s (expected: %s)" % (who, DNS_NAME, want)))
        elif want not in ours:
            found.append(("dns", "%s gives %s at %s, but this record is %s" % (who, " | ".join(ours), DNS_NAME, want)))
        else:
            good.append("DNS (%s) names this record" % who)

    # 2. what the server says it runs
    status, body = get(site + STATEMENT)
    statement = None
    if status == 200:
        try:
            statement = json.loads(body.decode("utf-8"))
        except ValueError:
            statement = None
    if status != 200 or not isinstance(statement, dict):
        found.append(("unreachable", "the server's statement %s answered %s" % (STATEMENT, status or "nothing")))
    else:
        stated = statement.get("release")
        own = release_id(statement.get("files") or {})
        if stated != own:
            found.append(("changed", "the server's statement says release %s, but the files it lists make %s" % (stated, own)))
        elif stated != release:
            earlier = os.path.isfile(os.path.join(releases_dir, "%s.json" % stated)) if releases_dir else False
            found.append(("unpublished", "the server says it runs %s, %s; the current published release is %s"
                          % (stated, "an earlier published release" if earlier else "which is not in this record", release)))
        elif statement.get("files") != files:
            found.append(("changed", "the server's statement lists other files than the record for the same release"))
        else:
            good.append("the server says it runs %s, the published release" % release)

    # 3. the served bytes at every address the record lists (the libraries a few at a time unless everything)
    always = sorted(a for a, f in files.items() if f.get("kind") != "library")
    libraries = sorted(a for a, f in files.items() if f.get("kind") == "library")
    if not everything and libraries:
        h = int(time.time() // 3600) if hour is None else hour
        start = (h * LIBRARIES_PER_RUN) % len(libraries)
        libraries = (libraries + libraries)[start:start + min(LIBRARIES_PER_RUN, len(libraries))]
    for address in always + libraries:
        status, body = get(site + address)
        if status == 200:
            got = sri(body)
            if got == files[address]["sha384"]:
                good.append("%s matches" % address)
            else:
                found.append(("changed", "%s is served with other bytes (%s, the record has %s)" % (address, got, files[address]["sha384"])))
        elif status == 404:
            found.append(("changed", "%s, which the published release loads, isn't served (404)" % address))
        else:
            found.append(("unreachable", "%s answered %s" % (address, status or "nothing")))
        if pause:
            time.sleep(pause)
    return found, good


def run_gh(args):
    r = subprocess.run(["gh"] + args, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("gh %s: %s" % (" ".join(args[:2]), r.stderr.strip()))
    return r.stdout


def manage_issues(found, run_url, notice_hours, gh=run_gh, now=None):
    """One open issue per kind of finding; closed when it clears. Returns True when the run must fail: an alarm, or a
    notice whose issue has been open longer than notice_hours."""
    now = now or datetime.now(timezone.utc)
    open_issues = {i["title"]: i for i in json.loads(gh(["issue", "list", "--state", "open", "--limit", "100", "--json", "number,title,createdAt"]) or "[]")}
    fail = False
    for kind, title in TITLES.items():
        lines = [m for k, m in found if k == kind]
        issue = open_issues.get(title)
        if lines:
            if issue is None:
                body = "Found by the scheduled check at %s.\n\n%s\n\n**What to do:** %s\n\nRun: %s\n\nThis issue closes itself when a later check is clear." % (
                    now.strftime("%Y-%m-%d %H:%M UTC"), "\n".join("- " + m for m in lines), WHAT_TO_DO[kind], run_url)
                gh(["issue", "create", "--title", title, "--body", body])
                print("opened: " + title)
            if kind in ALARMS:
                fail = True
            elif issue is not None:
                opened = datetime.strptime(issue["createdAt"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                if (now - opened).total_seconds() > notice_hours * 3600:
                    print("still open after %s hours: %s" % (notice_hours, title))
                    fail = True
        elif issue is not None:
            gh(["issue", "close", str(issue["number"]), "--comment", "Clear at %s: %s" % (now.strftime("%Y-%m-%d %H:%M UTC"), run_url)])
            print("closed: " + title)
    return fail


def report(found, good, out=sys.stdout):
    for g in good:
        print("ok      " + g, file=out)
    for kind, message in found:
        print(("DIFFERS " if kind in ALARMS else "NOTICE  ") + message, file=out)
    if not found:
        print("Everything checked matches the published record.", file=out)


def main(argv):
    here = os.path.dirname(os.path.abspath(__file__))
    args = list(argv)

    def opt(name, default=None):
        return args[args.index(name) + 1] if name in args and args.index(name) + 1 < len(args) else default

    if "--selftest" in args:
        return selftest()
    record_path = opt("--record", os.path.join(here, "current.json"))
    if "--watch" in args and not os.path.isfile(record_path):
        print("No release is published yet (no current.json): nothing to compare.")
        return 0
    try:
        doc, raw = load_record(record_path)
    except (OSError, ValueError) as e:
        print("Couldn't read the record %s: %s" % (record_path, e))
        return 3
    if "--file" in args:
        data = open(opt("--file"), "rb").read()
        got = sri(data)
        where = [a for a, f in (doc.get("files") or {}).items() if f.get("sha384") == got]
        print(got)
        print(("In the record of %s at %s" % (doc.get("release"), ", ".join(where))) if where else "Not in the record of %s." % doc.get("release"))
        return 0 if where else 1
    found = check_record(doc, raw)
    good = []
    if not found:
        watch = "--watch" in args
        f2, good = check_live(doc, raw, opt("--site", SITE), os.path.join(here, "releases"), "--all" in args,
                              pause=1.0 if "--all" in args else 0.3)
        found += f2
        if watch:
            summary = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary:
                with open(summary, "a", encoding="utf-8") as s:
                    s.write("## Vault release %s\n\n" % doc.get("release"))
                    report(found, good, s)
    report(found, good)
    if "--watch" in args:
        run_url = "%s/%s/actions/runs/%s" % (os.environ.get("GITHUB_SERVER_URL", "https://github.com"), os.environ.get("GITHUB_REPOSITORY", ""), os.environ.get("GITHUB_RUN_ID", ""))
        try:
            fail = manage_issues(found, run_url, float(os.environ.get("NOTICE_HOURS", "12")))
        except Exception as e:  # noqa: BLE001 - the run fails visibly; the findings are printed above
            print("Couldn't open or close issues: %s" % e)
            return 1
        return 1 if fail else 0
    if any(k in ALARMS for k, _ in found):
        return 1
    return 2 if found else 0


def selftest():
    fails = []

    def ok(what, passed):
        print(("PASS  " if passed else "FAIL  ") + what)
        passed or fails.append(what)

    page, lib1, lib2, css = b"page()", b"lib1", b"lib2", b"body{}"
    files = {
        "/assets/js/bundles/vault-app.1.js": {"kind": "page-script", "sha384": sri(page)},
        "/assets/js/vendor/a.js": {"kind": "library", "sha384": sri(lib1)},
        "/assets/js/vendor/b.js": {"kind": "library", "sha384": sri(lib2)},
        "/build/assets/app.css": {"kind": "build", "sha384": sri(css)},
    }
    doc = {"format": FORMAT, "release": release_id(files), "files": files, "commit": "a" * 40, "offline_tool": {"file": "x.html", "sha256": "b" * 64}, "outside": []}
    raw = canonical(doc).encode("utf-8")
    ok("the release id is vault- and 16 hex, the same in any order", release_id(files).startswith("vault-") and len(release_id(files)) == 22
       and release_id(dict(reversed(list(files.items())))) == release_id(files))
    lines = "".join("%s %s\n" % (a, files[a]["sha384"]) for a in sorted(files))
    ok("... worked out over '<address> <sha384>' lines", release_id(files) == "vault-" + hashlib.sha256(lines.encode()).hexdigest()[:16])
    ok("the SHA-384 is written as the browser's integrity is", sri(b"") == "sha384-OLBgp1GsljhM2TJ+sbHjaiH9txEUvgdDTAzHv2P24donTt6/529l+9Ua0vFImLlb")
    ok("a record checks out by itself", check_record(doc, raw) == [])
    edited = json.loads(raw)
    edited["files"]["/assets/js/vendor/a.js"]["sha384"] = sri(b"evil")
    ok("... a hash changed by hand is found", any(k == "record" for k, _ in check_record(edited, canonical(edited).encode())))
    ok("... and so is a record not written the usual way", any(k == "record" for k, _ in check_record(doc, json.dumps(doc).encode())))
    ok("the DNS value is read back", parse_dns(dns_value(doc["release"], raw)) == {"release": doc["release"], "sha256": hashlib.sha256(raw).hexdigest()})

    statement = {"format": FORMAT, "release": doc["release"], "files": files}
    served = {"/assets/js/bundles/vault-app.1.js": page, "/assets/js/vendor/a.js": lib1, "/assets/js/vendor/b.js": lib2, "/build/assets/app.css": css}

    def site(st=statement, srv=served, dns=None):
        dns_answer = {"Answer": [{"data": '"%s"' % (dns or dns_value(doc["release"], raw))}]}

        def get(url, *_):
            if url.startswith(tuple(RESOLVERS.values())):
                return 200, json.dumps(dns_answer).encode()
            path = url[len("https://vault.test"):]
            if path == STATEMENT:
                return (200, json.dumps(st).encode()) if st is not None else (503, b"")
            return (200, srv[path]) if path in srv else (404, b"")
        return get

    run = lambda get, everything=True: check_live(doc, raw, "https://vault.test", None, everything, get=get, pause=0)  # noqa: E731
    found, good = run(site())
    ok("the honest site matches: DNS, statement and every file", found == [] and len(good) == 2 + 1 + 4)
    found, _ = run(site(srv=dict(served, **{"/assets/js/bundles/vault-app.1.js": b"page(); steal()"})))
    ok("a page script served with other bytes is an alarm", [k for k, _ in found] == ["changed"])
    found, _ = run(site(srv={a: b for a, b in served.items() if a != "/build/assets/app.css"}))
    ok("... and so is a listed file that isn't served", [k for k, _ in found] == ["changed"])
    other = dict(files, **{"/assets/js/bundles/vault-app.2.js": {"kind": "page-script", "sha384": sri(b"new")}})
    found, _ = run(site(st={"format": FORMAT, "release": release_id(other), "files": other}))
    ok("a live release that isn't the published one is a notice", [k for k, _ in found] == ["unpublished"])
    found, _ = run(site(st={"format": FORMAT, "release": doc["release"], "files": other}))
    ok("a statement whose release doesn't match its own files is an alarm", [k for k, _ in found] == ["changed"])
    found, _ = run(site(dns="v=kvr1 release=vault-0000000000000000 sha256=" + "0" * 64))
    ok("a DNS record for another record is a notice (from each resolver)", [k for k, _ in found] == ["dns", "dns"])
    found, _ = run(site(st=None))
    ok("a statement that doesn't answer is a notice", [k for k, _ in found] == ["unreachable"])
    _, good = check_live(doc, raw, "https://vault.test", None, False, get=site(), pause=0, hour=0)
    ok("the watcher checks the libraries a few at a time, every other file every time", sum(1 for g in good if "/vendor/" in g) == 2 and any("app.css" in g for g in good))

    calls = []
    issues = []

    def gh(args):
        calls.append(args[:2])
        if args[:2] == ["issue", "list"]:
            return json.dumps(issues)
        return ""
    now = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
    fail = manage_issues([("changed", "x differs")], "run", 12, gh=gh, now=now)
    ok("an alarm opens its issue and fails the run", fail and ["issue", "create"] in calls)
    calls.clear()
    issues[:] = [{"number": 7, "title": TITLES["unpublished"], "createdAt": "2027-01-01T08:00:00Z"}]
    fail = manage_issues([("unpublished", "y")], "run", 12, gh=gh, now=now)
    ok("a notice open for 4 hours doesn't fail the run and opens nothing new", not fail and ["issue", "create"] not in calls)
    fail = manage_issues([("unpublished", "y")], "run", 2, gh=gh, now=now)
    ok("... open longer than NOTICE_HOURS, it fails the run", fail)
    calls.clear()
    fail = manage_issues([], "run", 12, gh=gh, now=now)
    ok("a clear run closes the open issue", not fail and ["issue", "close"] in calls)

    print("verify.py self-test: " + ("all passed" if not fails else "%d failed" % len(fails)))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
