"""Public vulnerability records from the two official databases only: NVD, then the CVE Program (MITRE).

Runs on the host, not in the sandbox, so the agent gets no general web access: the hosts are fixed here
and only the search words leave. No match means "cannot confirm", never a guess.
"""
from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, timedelta

from claude_agent_sdk import tool

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?"
MITRE = "https://cveawg.mitre.org/api/cve/"
GAP_S = 6.5          # NVD asks for at most 5 requests per 30 s without a key
SHOW = 12
_lock, _last = threading.Lock(), [0.0]
NONE = "NO MATCH in the official databases. Do not name a CVE for this: say \"cannot confirm\"."


def _get(url: str) -> dict:
    with _lock:
        time.sleep(max(0.0, _last[0] + GAP_S - time.time()))
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "cve-lookup/1.0"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        finally:
            _last[0] = time.time()


def _versions(c: dict) -> list[str]:
    out = []
    for conf in c.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable"):
                    p = m["criteria"].split(":")
                    rng = [f"{w} {m[k]}" for k, w in (("versionStartIncluding", "from"), ("versionStartExcluding", "after"),
                           ("versionEndIncluding", "up to"), ("versionEndExcluding", "before")) if k in m]
                    out.append(f"{p[3]} {p[4]} " + (" ".join(rng) or p[5]))
    return list(dict.fromkeys(out))


def _show(c: dict) -> str:
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    score = next((f"{m[0]['cvssData']['baseScore']} {m[0]['cvssData'].get('baseSeverity', '')}".strip()
                  for k, m in sorted(c.get("metrics", {}).items(), reverse=True) if k.startswith("cvss") and m), "none")
    cwe = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])})
    return (f"{c['id']} (published {c.get('published', '')[:10]}, status {c.get('vulnStatus', '?')}, CVSS {score}, "
            f"{', '.join(cwe) or 'no CWE'})\n  {desc[:700]}\n  affected: {'; '.join(_versions(c)[:6]) or 'not listed'}"
            f"\n  references: {' '.join([r['url'] for r in c.get('references', [])][:4]) or 'none'}")


def lookup(query: str, published_from: str = "") -> str:
    q = re.sub(r"\s+", " ", str(query or "")).strip()[:100]
    if not q:
        return "Give a CVE number or product words."
    try:
        if m := re.fullmatch(r"CVE-\d{4}-\d{4,7}", q, re.I):
            q = q.upper()
            try:
                hits = _get(NVD + urllib.parse.urlencode({"cveId": q}))["vulnerabilities"]
                if hits:
                    return "[NVD]\n" + _show(hits[0]["cve"])
            except (urllib.error.URLError, TimeoutError):
                pass
            try:
                d = _get(MITRE + q)
                cna = d["containers"].get("cna", {})
                text = next((x["value"] for x in cna.get("descriptions", []) if x.get("lang", "").startswith("en")), "")
                return f"[CVE Program]\n{q} (state {d['cveMetadata']['state']})\n  {text[:700]}"
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return NONE
                raise
        when = {}
        if m := re.fullmatch(r"(\d{4}-\d{2}-\d{2})", str(published_from or "").strip()):
            d0 = date.fromisoformat(m[1])                       # NVD allows a window of 120 days at most
            when = {"pubStartDate": f"{d0}T00:00:00.000", "pubEndDate": f"{d0 + timedelta(days=119)}T00:00:00.000"}
        ask = lambda **k: _get(NVD + urllib.parse.urlencode({"keywordSearch": q, "resultsPerPage": SHOW, **when, **k}))
        d = ask()
        total = d["totalResults"]
        if not total:
            return NONE + " (Every word must appear in the record, so also try fewer or plainer words.)"
        if total > SHOW:                      # NVD lists oldest first; the newest are usually wanted
            d = ask(startIndex=total - SHOW)
        rows = [_show(v["cve"]) for v in reversed(d["vulnerabilities"])]
        return (f"[NVD] {total} record(s) match" + (f", newest {SHOW} shown; add words to narrow it" if total > SHOW else "")
                + ". A match on words is not proof: compare product and version.\n\n" + "\n\n".join(rows))
    except Exception as e:
        return f"LOOKUP FAILED ({type(e).__name__}). This is not a \"no match\": say it could not be checked."


def cve_tool():
    @tool("cve_lookup", "Look up public vulnerability records in the official CVE databases (NVD, CVE Program). "
          "Give a CVE number, or product and flaw words such as 'openssl heartbeat'. Use it before you name any "
          "CVE. If nothing matches, report 'cannot confirm'. Optional published_from = YYYY-MM-DD shows only records from "
          "the 120 days after that date.", {"query": str, "published_from": str})
    async def cve_lookup(args):
        import asyncio
        return {"content": [{"type": "text", "text": await asyncio.to_thread(lookup, args.get("query", ""), args.get("published_from", ""))}]}
    return cve_lookup


if __name__ == "__main__":
    import sys
    print(lookup(" ".join(sys.argv[1:])))
