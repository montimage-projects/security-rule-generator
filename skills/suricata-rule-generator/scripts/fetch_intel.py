#!/usr/bin/env python3
"""Fetch a short, cited summary of a CVE or MITRE ATT&CK technique.

Usage:
  fetch_intel.py CVE-2021-44228
  fetch_intel.py T1046            # or T1499.002, or a CAPEC id like CAPEC-469

Sources: CVE -> cveawg.mitre.org (fallback: NVD API 2.0); ATT&CK -> attack.mitre.org page;
CAPEC -> capec.mitre.org page. Prints Markdown to stdout. Exit 0 on success or --help, 1 on
usage error, 3 when every source failed (network down or unknown id).
"""
import html
import json
import re
import sys
import urllib.request

UA = {"User-Agent": "suricata-rule-generator/1.0 (+https://github.com/montimage-projects/security-rule-generator)"}
HINT_DOMAINS = ("github.com", "exploit-db.com", "packetstormsecurity", "vulhub", "pcap",
                "wireshark", "malware-traffic-analysis", "netresec", "rapid7", "metasploit")


def get(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="replace")


def text_of(fragment):
    fragment = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", fragment, flags=re.S)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


def cve(cid):
    errors = []
    try:
        d = json.loads(get(f"https://cveawg.mitre.org/api/cve/{cid}"))
        cna = d["containers"]["cna"]
        desc = next((x["value"] for x in cna.get("descriptions", []) if x.get("lang", "").startswith("en")), "")
        cwes = [x.get("description", "") for p in cna.get("problemTypes", []) for x in p.get("descriptions", [])]
        affected = [f"{a.get('vendor', '?')} {a.get('product', '?')}" for a in cna.get("affected", [])]
        metrics = []
        for m in cna.get("metrics", []):
            for k, v in m.items():
                if isinstance(v, dict) and "baseScore" in v:
                    metrics.append(f"{k} {v['baseScore']} {v.get('vectorString', '')}")
        refs = [r["url"] for r in cna.get("references", [])]
        return render(cid, f"https://www.cve.org/CVERecord?id={cid}", desc, cwes, affected, metrics, refs)
    except Exception as e:  # noqa: BLE001 - report and try the fallback
        errors.append(f"cveawg.mitre.org: {e}")
    try:
        d = json.loads(get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cid}"))
        v = d["vulnerabilities"][0]["cve"]
        desc = next((x["value"] for x in v["descriptions"] if x["lang"] == "en"), "")
        cwes = [x["value"] for w in v.get("weaknesses", []) for x in w.get("description", [])]
        metrics = [f"{k} {m[0]['cvssData']['baseScore']} {m[0]['cvssData'].get('vectorString', '')}"
                   for k, m in v.get("metrics", {}).items() if m]
        refs = [r["url"] for r in v.get("references", [])]
        return render(cid, f"https://nvd.nist.gov/vuln/detail/{cid}", desc, cwes, [], metrics, refs)
    except Exception as e:  # noqa: BLE001
        errors.append(f"NVD: {e}")
    fail(cid, errors)


def render(cid, src, desc, cwes, affected, metrics, refs):
    out = [f"## {cid}", f"Source: {src}", "", f"**Description:** {desc}", ""]
    if cwes:
        out.append("**Weakness:** " + "; ".join(sorted(set(cwes))))
    if affected:
        out.append("**Affected:** " + "; ".join(affected[:10]))
    if metrics:
        out.append("**Scores:** " + "; ".join(metrics))
    hints = [r for r in refs if any(h in r.lower() for h in HINT_DOMAINS)]
    out += ["", "**References likely to hold a PoC, lab or pcap:**"] + [f"- {r}" for r in hints[:15]]
    out += ["", "**Other references:**"] + [f"- {r}" for r in refs if r not in hints][:15]
    return "\n".join(out)


def page(url, title_hint):
    raw = get(url)
    title = re.search(r"<title>(.*?)</title>", raw, re.S)
    body = re.search(r'<div class="description-body">(.*?)</div>', raw, re.S) or \
        re.search(r'<div[^>]*id="Description"[^>]*>(.*?)</div>', raw, re.S)
    det = re.search(r'(?:id="detection"|<h2[^>]*>\s*Detection)(.*?)(?:<h2|$)', raw, re.S)
    out = [f"## {text_of(title.group(1)) if title else title_hint}", f"Source: {url}", ""]
    out.append("**Description:** " + (text_of(body.group(1))[:2500] if body else
               "(could not extract; open the source URL)"))
    if det:
        out += ["", "**Detection notes (from source):** " + text_of(det.group(1))[:2000]]
    return "\n".join(out)


def fail(ident, errors):
    print(f"Error: could not fetch {ident}. " + " | ".join(errors) +
          ". Check the id spelling and network access, then retry or open the source page by hand.",
          file=sys.stderr)
    sys.exit(3)


def main():
    if len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        sys.exit(0)
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        sys.exit(1)
    ident = sys.argv[1].strip().upper()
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
        print(f"Error: '{sys.argv[1]}' is not a CVE (CVE-YYYY-NNNN), ATT&CK (T1234 or T1234.001) "
              "or CAPEC (CAPEC-123) id. For a plain-text attack description, skip this script.",
              file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
