#!/usr/bin/env python3
"""
dns_enum_async.py -- async DNS enumeration + crt.sh CT lookup + JSON/CSV output
Usage:
    python dns_enum_async.py target.tld [wordlist.txt] [--threads N] [--timeout S]
Example:
    python dns_enum_async.py example.com subdomains.txt
Notes:
    - Requires: aiodns, aiohttp, dnspython, tqdm
    - AXFR (zone transfer) is attempted against NS servers but runs in thread executor.
    - Be careful: scanning domains you don't own may be illegal. Use only for permitted targets or labs.
"""

import sys
import os
import argparse
import asyncio
import aiodns
import aiohttp
import dns.query
import dns.zone
import dns.exception
import dns.resolver
import csv
import json
from dns.reversename import from_address
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address
from tqdm.asyncio import tqdm_asyncio

# ------------ Config & utilities -------------
DEFAULT_WORDS = ["www","mail","ftp","dev","staging","api","admin","test","smtp","blog","portal","secure","vpn","ns1","ns2"]
CRT_SH_JSON = "https://crt.sh/?q=%25.{domain}&output=json"  # %25 == %
OUTPUT_PREFIX = "dns_enum"

# safe semaphore wrapper
class BoundedSemaphore:
    def __init__(self, limit):
        self._sem = asyncio.Semaphore(limit)
    async def __aenter__(self):
        await self._sem.acquire()
    async def __aexit__(self, exc_type, exc, tb):
        self._sem.release()

# ------------ AXFR (blocking) run in thread -------------
def try_axfr_blocking(domain, ns_host, timeout=10):
    """Run AXFR via dnspython in blocking thread. Returns list of names if success."""
    try:
        # ns_host may be IP or hostname. Use as-is.
        axfr = dns.query.xfr(ns_host, domain, timeout=timeout)
        z = dns.zone.from_xfr(axfr)
        if z is None:
            return []
        names = []
        for n in z.nodes.keys():
            name = str(n)
            if name == "@":
                fqdn = domain
            else:
                fqdn = f"{name}.{domain}".rstrip('.')
            names.append(fqdn)
        return list(sorted(set(names)))
    except Exception:
        return []

# ------------ Async DNS functions (aiodns) -------------
class AsyncDNS:
    def __init__(self, concurrent=200, timeout=5.0):
        self.resolver = aiodns.DNSResolver(timeout=timeout)
        self.sem = BoundedSemaphore(concurrent)

    async def query(self, name, qtype="A"):
        async with self.sem:
            try:
                ans = await self.resolver.query(name, qtype)
                # aiodns returns different structures depending on qtype
                if isinstance(ans, list):
                    return [getattr(r, 'host', getattr(r, 'txt', getattr(r,'name', str(r)))) for r in ans]
                else:
                    # single result
                    return [getattr(ans, 'host', getattr(ans, 'txt', getattr(ans,'name', str(ans))))]
            except aiodns.error.DNSError:
                return []
            except Exception:
                return []

    async def reverse(self, ip):
        # convert ip to PTR name and query PTR
        try:
            # aiodns supports query(for PTR) via resolver.query
            rev = from_address(ip)
            return await self.query(str(rev), "PTR")
        except Exception:
            return []

# ------------ crt.sh lookup (Certificate Transparency) -------------
async def crt_sh_lookup(session, domain, timeout=10):
    url = CRT_SH_JSON.format(domain=domain)
    try:
        async with session.get(url, timeout=timeout) as resp:
            if resp.status != 200:
                return []
            text = await resp.text()
            # crt.sh returns JSON array or sometimes text "No entries found" -> handle
            try:
                arr = json.loads(text)
                # extract names from "name_value" which may have multiple names separated by \n
                names = set()
                for obj in arr:
                    nv = obj.get("name_value") or obj.get("common_name") or ""
                    for line in nv.splitlines():
                        name = line.strip()
                        if name:
                            # normalize wildcard and trailing dot
                            name = name.lstrip("*.").rstrip(".")
                            if name.endswith(domain):
                                names.add(name)
                return sorted(names)
            except json.JSONDecodeError:
                return []
    except asyncio.TimeoutError:
        return []
    except Exception:
        return []

# ------------ main enumeration logic -------------
async def enumerate_domain(domain, wordlist, args):
    dns_client = AsyncDNS(concurrent=args.concurrent, timeout=args.timeout)
    resolver = dns_client  # alias
    results = {
        "domain": domain,
        "records": {},
        "subdomains": {},
        "axfr": [],
        "crtsh": [],
    }

    # 1) Basic record types (A, AAAA, MX, NS, TXT, SOA, CNAME)
    basic_types = ["A","AAAA","MX","NS","TXT","SOA","CNAME"]
    for r in basic_types:
        vals = await resolver.query(domain, r)
        # normalize values to strings
        results["records"][r] = [str(v) for v in vals]

    # 2) Attempt AXFR against NS servers (blocking, run in threadpool)
    axfr_hits = []
    ns_list = results["records"].get("NS", [])
    if ns_list:
        # resolve NS hostnames to IPs using dnspython resolver (blocking) or try hostnames directly
        # We'll attempt AXFR against both the NS name and its A record if resolvable.
        loop = asyncio.get_event_loop()
        with ThreadPoolExecutor(max_workers=min(6, len(ns_list) or 1)) as pool:
            tasks = []
            for ns in ns_list:
                ns_host = ns.rstrip('.')
                # try the hostname (dnspython will handle resolving name) and also try resolve to A and try IP
                tasks.append(loop.run_in_executor(pool, try_axfr_blocking, domain, ns_host, args.axfr_timeout))
                # try resolve A record quickly and attempt AXFR against IP too
                try:
                    # quick sync resolution via dns.resolver to get IPs
                    answers = dns.resolver.resolve(ns_host, "A", lifetime=3.0)
                    for a in answers:
                        tasks.append(loop.run_in_executor(pool, try_axfr_blocking, domain, a.to_text(), args.axfr_timeout))
                except Exception:
                    pass
            done = await asyncio.gather(*tasks, return_exceptions=True)
            for r in done:
                if isinstance(r, list) and r:
                    axfr_hits.extend(r)
    if axfr_hits:
        results["axfr"] = sorted(set(axfr_hits))

    # 3) Brute-force subdomains (async)
    async def probe_name(name):
        rec = {"A": [], "AAAA": [], "PTR": []}
        a = await resolver.query(name, "A")
        if a:
            rec["A"] = a
        a6 = await resolver.query(name, "AAAA")
        if a6:
            rec["AAAA"] = a6
        # for each IP do reverse PTR lookup
        ips = rec["A"] + rec["AAAA"]
        if ips:
            for ip in ips:
                try:
                    # normalize ip (strip potential IPv6 zone)
                    ipn = ip.split('%')[0]
                    ptrs = await resolver.reverse(ipn)
                    if ptrs:
                        rec["PTR"].extend(ptrs)
                except Exception:
                    pass
        return name, rec

    # prepare unique candidate list: given wordlist + crtsh candidate (to be filled later)
    candidates = []
    for w in wordlist:
        w = w.strip()
        if not w:
            continue
        candidates.append(f"{w}.{domain}")
    # limit candidates if user passed max_subdomains
    if args.max_subs and len(candidates) > args.max_subs:
        candidates = candidates[:args.max_subs]

    # probe in batches with tqdm progress
    sub_results = {}
    if candidates:
        sem = asyncio.Semaphore(args.concurrent)
        async def guarded_probe(name):
            async with sem:
                return await probe_name(name)

        tasks = [guarded_probe(n) for n in candidates]
        # use tqdm_asyncio for progress
        for coro in tqdm_asyncio.as_completed(tasks, desc="Probing subdomains", total=len(tasks)):
            name, rec = await coro
            if rec["A"] or rec["AAAA"]:
                sub_results[name] = rec

    results["subdomains"].update(sub_results)

    # 4) Certificate Transparency lookup via crt.sh
    async with aiohttp.ClientSession() as session:
        crt_names = await crt_sh_lookup(session, domain, timeout=args.timeout)
        results["crtsh"] = crt_names

    # 5) Probe CRT names that are not already captured
    extra_crt_candidates = [n for n in results["crtsh"] if n not in results["subdomains"]]
    if extra_crt_candidates:
        # limit to some number
        if args.max_crt and len(extra_crt_candidates) > args.max_crt:
            extra_crt_candidates = extra_crt_candidates[:args.max_crt]
        # probe
        tasks = [probe_name(n) for n in extra_crt_candidates]
        done = await asyncio.gather(*tasks, return_exceptions=True)
        for item in done:
            if isinstance(item, tuple):
                name, rec = item
                if rec["A"] or rec["AAAA"]:
                    results["subdomains"][name] = rec

    return results

# ------------ Output helpers -------------
def save_json(data, prefix):
    fname = f"{prefix}.json"
    with open(fname, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    return fname

def save_csv(data, prefix):
    fname = f"{prefix}.csv"
    # write rows: type,name,value
    rows = []
    domain = data.get("domain")
    # basic records
    for rtype, vals in data.get("records", {}).items():
        for v in vals:
            rows.append([rtype, domain, v])
    # axfr
    for v in data.get("axfr", []):
        rows.append(["AXFR", domain, v])
    # subdomains
    for name, rec in sorted(data.get("subdomains", {}).items()):
        for a in rec.get("A", []):
            rows.append(["A", name, a])
        for a in rec.get("AAAA", []):
            rows.append(["AAAA", name, a])
        for p in rec.get("PTR", []):
            rows.append(["PTR", name, p])
    # crtsh
    for v in data.get("crtsh", []):
        rows.append(["CRT", domain, v])

    with open(fname, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["type","name","value"])
        writer.writerows(rows)
    return fname

def pretty_print(results):
    domain = results.get("domain")
    print("="*60)
    print(f"Target: {domain}")
    print("="*60)
    print("Basic Records:")
    for r, vals in results.get("records", {}).items():
        print(f"  {r}: {', '.join(vals) if vals else '-'}")
    print("-"*60)
    if results.get("axfr"):
        print("AXFR (zone transfer) — entries:")
        for v in results["axfr"]:
            print(f"   - {v}")
        print("-"*60)
    subcnt = len(results.get("subdomains", {}))
    print(f"Subdomains found: {subcnt}")
    # print a few examples
    printed = 0
    for name, rec in sorted(results.get("subdomains", {}).items()):
        print(f"  {name}")
        if rec.get("A"):
            print(f"    A: {', '.join(rec['A'])}")
        if rec.get("AAAA"):
            print(f"    AAAA: {', '.join(rec['AAAA'])}")
        if rec.get("PTR"):
            print(f"    PTR: {', '.join(rec['PTR'])}")
        printed += 1
        if printed >= 20:
            break
    if subcnt > printed:
        print(f"  ... and {subcnt-printed} more")
    print("-"*60)
    print("Certificate Transparency (crt.sh) names:")
    for n in results.get("crtsh", [])[:30]:
        print(f"  - {n}")
    if len(results.get("crtsh", [])) > 30:
        print(f"  ... and {len(results.get('crtsh', [])) - 30} more")
    print("="*60)

# ------------ CLI and main -------------
def build_parser():
    p = argparse.ArgumentParser(description="Async DNS enumeration + crt.sh lookup + JSON output")
    p.add_argument("domain", help="target domain (example.com)")
    p.add_argument("wordlist", nargs="?", help="wordlist file (one subdomain per line)", default=None)
    p.add_argument("--concurrent", type=int, default=200, help="concurrent DNS queries (default 200)")
    p.add_argument("--timeout", type=float, default=5.0, help="DNS / HTTP timeout seconds (default 5.0)")
    p.add_argument("--axfr-timeout", dest="axfr_timeout", type=int, default=10, help="AXFR attempt timeout (default 10s)")
    p.add_argument("--max-subs", type=int, default=0, help="limit number of brute candidates (0=all)")
    p.add_argument("--max-crt", type=int, default=1000, help="max crt.sh names to probe (default 1000)")
    p.add_argument("--output-prefix", default=None, help="output filename prefix")
    return p

async def async_main(args):
    domain = args.domain.strip().rstrip(".")
    # load wordlist
    words = []
    if args.wordlist and os.path.isfile(args.wordlist):
        with open(args.wordlist, "r", encoding="utf-8", errors="ignore") as f:
            for l in f:
                l = l.strip()
                if l:
                    words.append(l)
    else:
        words = DEFAULT_WORDS

    # apply max subs limit if set and >0
    if args.max_subs and args.max_subs > 0:
        words = words[:args.max_subs]

    res = await enumerate_domain(domain, words, args)
    res["domain"] = domain
    prefix = args.output_prefix or f"{OUTPUT_PREFIX}_{domain}"
    jsonf = save_json(res, prefix)
    csvf = save_csv(res, prefix)
    pretty_print(res)
    print(f"Saved JSON -> {jsonf}")
    print(f"Saved CSV  -> {csvf}")

def main():
    parser = build_parser()
    args = parser.parse_args()
    # small validation
    if args.max_subs and args.max_subs < 0:
        parser.error("--max-subs must be >= 0")
    try:
        asyncio.run(async_main(args))
    except KeyboardInterrupt:
        print("\nInterrupted by user")

if __name__ == "__main__":
    main()
