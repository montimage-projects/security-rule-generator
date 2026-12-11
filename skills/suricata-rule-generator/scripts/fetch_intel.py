#!/usr/bin/env python3
"""Fetch a short, cited summary of a CVE or MITRE ATT&CK technique.

Usage:
  fetch_intel.py CVE-2021-44228
  fetch_intel.py T1046            # or T1499.002, or a CAPEC id like CAPEC-469
  fetch_intel.py T1046 --capec    # CAPEC attack patterns mapped to the technique
  fetch_intel.py CVE-2021-44228 --capec   # CAPEC attack patterns linked to the CVE's CWE ids
  fetch_intel.py T1046 --capec --bundle stix-capec.json   # read a downloaded bundle

Sources: CVE -> cveawg.mitre.org (fallback: NVD API 2.0; env overrides FETCH_INTEL_CVE_URL
and FETCH_INTEL_NVD_URL, where {id} stands for the CVE id); ATT&CK -> attack.mitre.org page;
CAPEC -> capec.mitre.org page; --capec -> the MITRE CAPEC STIX bundle (mitre/cti on
GitHub, env override FETCH_INTEL_CAPEC_URL). A CVE with --capec takes the CWE ids from
the CVE record (NVD when the CVE Program record names none) and lists the CAPEC patterns
whose CWE links include one; with no CWE id or no link it prints a "none" line. Listed
patterns are candidates: confirm each on its capec.mitre.org page before citing it.
The bundle is ~4.5 MB and fetched on every call; pass --bundle <path> to reuse a local
copy instead of re-downloading it. Prints Markdown to stdout. Exit 0 on success or
--help, 1 on usage error, 3 when every source failed (network down or unknown id).
Every skill ships the same copy; the User-Agent names the skill it runs from.
"""

import html
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

UA = {
    "User-Agent": f"{Path(__file__).resolve().parent.parent.name}/1.0"
    " (+https://github.com/montimage-projects/security-rule-generator)"
}
CAPEC_STIX_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/capec/2.1/stix-capec.json"
)
CVE_URL = "https://cveawg.mitre.org/api/cve/{id}"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={id}"
CWE_ID = re.compile(r"(?<![A-Za-z0-9-])CWE-\d+")
HINT_DOMAINS = (
    "github.com",
    "exploit-db.com",
    "packetstormsecurity",
    "vulhub",
    "pcap",
    "wireshark",
    "malware-traffic-analysis",
    "netresec",
    "rapid7",
    "metasploit",
)


def get(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="replace")


def text_of(fragment):
    fragment = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", fragment, flags=re.DOTALL)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


def cve_program_record(cid):
    """(fetched url, description, weakness texts, affected, metrics, refs) from cveawg.mitre.org."""
    url = os.environ.get("FETCH_INTEL_CVE_URL", CVE_URL).replace("{id}", cid)
    d = json.loads(get(url))
    cna = d["containers"]["cna"]
    desc = next(
        (
            x["value"]
            for x in cna.get("descriptions", [])
            if x.get("lang", "").startswith("en")
        ),
        "",
    )
    # ADP containers (CISA-ADP) often add the CWE a CNA left out.
    cwes = [
        x.get("description", "")
        if x.get("cweId", "") in x.get("description", "")
        else f"{x['cweId']} {x.get('description', '')}".strip()
        for c in [cna, *d["containers"].get("adp", [])]
        for p in c.get("problemTypes", [])
        for x in p.get("descriptions", [])
    ]
    affected = [
        f"{a.get('vendor', '?')} {a.get('product', '?')}"
        for a in cna.get("affected", [])
    ]
    metrics = []
    for m in cna.get("metrics", []):
        for k, v in m.items():
            if isinstance(v, dict) and "baseScore" in v:
                metrics.append(f"{k} {v['baseScore']} {v.get('vectorString', '')}")
    refs = [r["url"] for r in cna.get("references", [])]
    return url, desc, cwes, affected, metrics, refs


def nvd_record(cid):
    """(fetched url, description, weakness texts, affected, metrics, refs) from the NVD API."""
    url = os.environ.get("FETCH_INTEL_NVD_URL", NVD_URL).replace("{id}", cid)
    d = json.loads(get(url))
    v = d["vulnerabilities"][0]["cve"]
    desc = next((x["value"] for x in v["descriptions"] if x["lang"] == "en"), "")
    cwes = [
        x["value"] for w in v.get("weaknesses", []) for x in w.get("description", [])
    ]
    metrics = [
        f"{k} {m[0]['cvssData']['baseScore']} {m[0]['cvssData'].get('vectorString', '')}"
        for k, m in v.get("metrics", {}).items()
        if m
    ]
    refs = [r["url"] for r in v.get("references", [])]
    return url, desc, cwes, [], metrics, refs


def cve(cid):
    errors = []
    try:
        _, desc, cwes, affected, metrics, refs = cve_program_record(cid)
        return render(
            cid,
            f"https://www.cve.org/CVERecord?id={cid}",
            desc,
            cwes,
            affected,
            metrics,
            refs,
        )
    except Exception as e:  # noqa: BLE001 - report and try the fallback
        errors.append(f"cveawg.mitre.org: {e}")
    try:
        _, desc, cwes, affected, metrics, refs = nvd_record(cid)
        return render(
            cid,
            f"https://nvd.nist.gov/vuln/detail/{cid}",
            desc,
            cwes,
            affected,
            metrics,
            refs,
        )
    except Exception as e:  # noqa: BLE001
        errors.append(f"NVD: {e}")
    fail(cid, errors)


def cwe_ids(texts):
    """Sorted CWE-<n> ids in weakness texts; NVD's NVD-CWE-noinfo and NVD-CWE-Other name none."""
    return sorted(
        {m for t in texts for m in CWE_ID.findall(t)},
        key=lambda c: int(c.split("-")[1]),
    )


def cve_cwes(cid):
    """(CWE ids, fetched record urls) of a CVE: the CVE Program record, then NVD when it names none."""
    found, sources, errors = [], [], []
    for name, record in (("cveawg.mitre.org", cve_program_record), ("NVD", nvd_record)):
        try:
            url, _, cwes, _, _, _ = record(cid)
        except Exception as e:  # noqa: BLE001 - report and try the next source
            errors.append(f"{name}: {e}")
            continue
        sources.append(url)
        found = cwe_ids(cwes)
        if found:
            break
    if not sources:
        fail(cid, errors)
    if not found and errors:
        # The lookup still answers "none" (it never blocks a run), but a source that failed is said.
        print(
            f"Warning: {cid}: "
            + " | ".join(errors)
            + "; the CWE ids may be incomplete.",
            file=sys.stderr,
        )
    return found, sources


def render(cid, src, desc, cwes, affected, metrics, refs):
    out = [f"## {cid}", f"Source: {src}", "", f"**Description:** {desc}", ""]
    if cwes:
        out.append("**Weakness:** " + "; ".join(sorted(set(cwes))))
    if affected:
        out.append("**Affected:** " + "; ".join(affected[:10]))
    if metrics:
        out.append("**Scores:** " + "; ".join(metrics))
    hints = [r for r in refs if any(h in r.lower() for h in HINT_DOMAINS)]
    out += ["", "**References likely to hold a PoC, lab or pcap:**"] + [
        f"- {r}" for r in hints[:15]
    ]
    out += ["", "**Other references:**"] + [f"- {r}" for r in refs if r not in hints][
        :15
    ]
    return "\n".join(out)


def page(url, title_hint):
    raw = get(url)
    title = re.search(r"<title>(.*?)</title>", raw, re.DOTALL)
    body = re.search(
        r'<div class="description-body">(.*?)</div>', raw, re.DOTALL
    ) or re.search(r'<div[^>]*id="Description"[^>]*>(.*?)</div>', raw, re.DOTALL)
    det = re.search(
        r'(?:id="detection"|<h2[^>]*>\s*Detection)(.*?)(?:<h2|$)', raw, re.DOTALL
    )
    out = [
        f"## {text_of(title.group(1)) if title else title_hint}",
        f"Source: {url}",
        "",
    ]
    out.append(
        "**Description:** "
        + (
            text_of(body.group(1))[:2500]
            if body
            else "(could not extract; open the source URL)"
        )
    )
    if det:
        out += [
            "",
            "**Detection notes (from source):** " + text_of(det.group(1))[:2000],
        ]
    return "\n".join(out)


def fail(ident, errors):
    print(
        f"Error: could not fetch {ident}. "
        + " | ".join(errors)
        + ". Check the id spelling and network access, then retry or open the source page by hand.",
        file=sys.stderr,
    )
    sys.exit(3)


def capec_variants_for(bundle_text, tid):
    """Sorted [(CAPEC id, name, url, matched technique id)] mapped to `tid`.

    A mapping to the parent technique (T1110 for a T1110.001 query) counts too:
    it covers every sub-technique. The last tuple element keeps which id the row
    matched, so a caller can label rows inherited from the parent."""
    ids = {tid}
    if "." in tid:
        ids.add(tid.split(".")[0])
    rows = []
    for obj in json.loads(bundle_text).get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        refs = obj.get("external_references", [])
        matched = ids & {
            r.get("external_id") for r in refs if r.get("source_name") == "ATTACK"
        }
        if not matched:
            continue
        cap = next((r for r in refs if r.get("source_name") == "capec"), {})
        rows.append(
            (
                cap.get("external_id", ""),
                obj.get("name", ""),
                cap.get("url", ""),
                tid if tid in matched else min(matched),
            )
        )
    return sorted(
        rows,
        key=lambda r: int(r[0].rsplit("-", 1)[1]) if r[0].startswith("CAPEC-") else 0,
    )


def mapped_subtechniques(bundle_text, tid):
    """Sorted sub-technique ids of `tid` the bundle maps at least one CAPEC to."""
    subs = set()
    for obj in json.loads(bundle_text).get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        for r in obj.get("external_references", []):
            ext = r.get("external_id", "")
            if r.get("source_name") == "ATTACK" and ext.startswith(tid + "."):
                subs.add(ext)
    return sorted(subs)


def capec_for_cwes(bundle_text, cwes):
    """Sorted [(CAPEC id, name, url, linked CWE ids)] of the attack patterns linked to any of `cwes`."""
    wanted = set(cwes)
    rows = []
    for obj in json.loads(bundle_text).get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        refs = obj.get("external_references", [])
        linked = wanted & {
            r.get("external_id") for r in refs if r.get("source_name") == "cwe"
        }
        if not linked:
            continue
        cap = next((r for r in refs if r.get("source_name") == "capec"), {})
        rows.append(
            (
                cap.get("external_id", ""),
                obj.get("name", ""),
                cap.get("url", ""),
                sorted(linked, key=lambda c: int(c.split("-")[1])),
            )
        )
    return sorted(
        rows,
        key=lambda r: int(r[0].rsplit("-", 1)[1]) if r[0].startswith("CAPEC-") else 0,
    )


def load_bundle(ident, bundle_path):
    """(bundle text, where it came from): the local --bundle file, else the CAPEC STIX URL."""
    if bundle_path is not None:
        try:
            with open(bundle_path, encoding="utf-8", errors="replace") as f:
                return f.read(), bundle_path
        except OSError as e:
            fail(ident, [f"{bundle_path}: {e}"])
    url = os.environ.get("FETCH_INTEL_CAPEC_URL", CAPEC_STIX_URL)
    try:
        return get(url), url
    except Exception as e:  # noqa: BLE001
        fail(ident, [f"{url}: {e}"])


def cve_capec(cid, bundle_path=None):
    cwes, sources = cve_cwes(cid)
    out = [f"## CAPEC attack patterns linked to {cid} through its CWE ids"]
    out += [f"Source: {s}" for s in sources]
    if not cwes:
        out += ["", f"CAPEC: none — the {cid} record names no CWE id"]
        return "\n".join(out)
    bundle_text, url = load_bundle(cid, bundle_path)
    try:
        rows = capec_for_cwes(bundle_text, cwes)
    except Exception as e:  # noqa: BLE001
        fail(cid, [f"{url}: {e}"])
    out += [f"Source: {url}", "", "**Weakness:** " + ", ".join(cwes), ""]
    if rows:
        out += [
            f"- {capid} {name} — {u} (via {', '.join(linked)})"
            for capid, name, u, linked in rows
        ]
        out += [
            "",
            (
                "Candidates only: confirm each on its capec.mitre.org page "
                "(fetch_intel.py CAPEC-<n>) before citing it."
            ),
        ]
    else:
        out.append(
            f"CAPEC: none — no CAPEC attack pattern links to {', '.join(cwes)} in this bundle"
        )
    return "\n".join(out)


def capec(tid, bundle_path=None):
    bundle_text, url = load_bundle(tid, bundle_path)
    try:
        rows = capec_variants_for(bundle_text, tid)
        subs = (
            mapped_subtechniques(bundle_text, tid)
            if not rows and "." not in tid
            else []
        )
    except Exception as e:  # noqa: BLE001
        fail(tid, [f"{url}: {e}"])
    out = [f"## CAPEC attack patterns mapped to {tid}", f"Source: {url}", ""]
    if rows:
        out += [
            f"- {cid} {name} — {u}" + (f" (via parent {mid})" if mid != tid else "")
            for cid, name, u, mid in rows
        ]
    else:
        out.append(f"(no CAPEC attack pattern maps to {tid} in this bundle)")
        if subs:
            out.append(
                f"(sub-techniques {', '.join(subs)} have mappings — query them directly)"
            )
    return "\n".join(out)


def main():
    if len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        sys.exit(0)
    capec_mode = "--capec" in sys.argv[1:]
    bundle = None
    argv = []
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--capec":
            i += 1
        elif (
            args[i] == "--bundle"
            and i + 1 < len(args)
            and not args[i + 1].startswith("-")
        ):
            bundle = args[i + 1]
            i += 2
        elif args[i] == "--bundle":
            print("Error: --bundle needs a path", file=sys.stderr)
            sys.exit(1)
        else:
            argv.append(args[i])
            i += 1
    if len(argv) != 1 or argv[0].startswith("-"):
        print(__doc__, file=sys.stderr)
        sys.exit(1)
    ident = argv[0].strip().upper()
    if capec_mode or bundle is not None:
        if not capec_mode:
            print("Error: --bundle only applies to --capec.", file=sys.stderr)
            sys.exit(1)
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", ident):
            print(cve_capec(ident, bundle))
            return
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", ident):
            print(
                f"Error: --capec applies to an ATT&CK technique id (T1234 or T1234.001) "
                f"or a CVE id (CVE-YYYY-NNNN), not '{argv[0]}'.",
                file=sys.stderr,
            )
            sys.exit(1)
        print(capec(ident, bundle))
        return
    if re.fullmatch(r"CVE-\d{4}-\d{4,}", ident):
        print(cve(ident))
    elif re.fullmatch(r"T\d{4}(\.\d{3})?", ident):
        url = "https://attack.mitre.org/techniques/" + ident.replace(".", "/") + "/"
        try:
            print(page(url, ident))
        except Exception as e:  # noqa: BLE001
            fail(ident, [f"{url}: {e}"])
    elif re.fullmatch(r"CAPEC-\d+", ident):
        url = f"https://capec.mitre.org/data/definitions/{ident.split('-')[1]}.html"
        try:
            print(page(url, ident))
        except Exception as e:  # noqa: BLE001
            fail(ident, [f"{url}: {e}"])
    else:
        print(
            f"Error: '{sys.argv[1]}' is not a CVE (CVE-YYYY-NNNN), ATT&CK (T1234 or T1234.001) "
            "or CAPEC (CAPEC-123) id. For a plain-text attack description, skip this script.",
            file=sys.stderr,
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
