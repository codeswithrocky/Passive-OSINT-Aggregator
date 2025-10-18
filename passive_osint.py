#!/usr/bin/env python3
"""
Passive OSINT Aggregator
- Usage: python passive_osint.py --domain example.com
- Produces: results_<domain>_<ts>.json and summary_<domain>_<ts>.csv

Notes:
- Safe defaults: conservative timeouts and small rate limits.
- Optional features (GitHub search, HaveIBeenPwned) require API keys and are disabled by default.
"""

import argparse
import json
import csv
import sys
import time
import socket
from datetime import datetime
from typing import List, Dict, Any, Optional, Set

import requests
import whois
import dns.resolver
import tldextract
from bs4 import BeautifulSoup

# -----------------------
# Configuration / Defaults
# -----------------------
USER_AGENT = "PassiveOSINT/1.0 (+https://example.invalid)"
REQUEST_TIMEOUT = 8  # seconds
SLEEP_BETWEEN_HTTP = 1.0  # seconds - be polite
CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"  # %25 = %
GITHUB_SEARCH_URL = "https://api.github.com/search/code"
HIBP_PWNED_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{email}"


# -----------------------
# Helpers
# -----------------------
def now_ts() -> str:
    return datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")


def save_json(obj: Any, path: str):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)


def save_summary_csv(domain: str, findings: Dict[str, Any], path: str):
    """Write a compact CSV summary (domain, subdomains, ips, open_http (bool), notes)."""
    rows = []
    subdomains = findings.get("subdomains", {})
    for sub, info in subdomains.items():
        ips = ";".join(info.get("ips", []))
        http = info.get("http", {}).get("status_code", "")
        server = info.get("http", {}).get("server", "")
        rows.append([domain, sub, ips, http, server])
    # fallback: if no subdomains, include base domain row with top-level info
    if not rows:
        whois_info = findings.get("whois", {})
        rows.append([domain, domain, "", "", whois_info.get("registrar", "")])

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["target_domain", "host", "ips", "http_status", "server_header"])
        writer.writerows(rows)


# -----------------------
# Core collection functions
# -----------------------
def do_whois(domain: str) -> Dict[str, Any]:
    """Run WHOIS lookup using python-whois. Returns structured dict (best-effort)."""
    try:
        obj = whois.whois(domain)
    except Exception as e:
        return {"error": f"whois failed: {str(e)}"}
    # whois.whois returns objects with attributes possibly being lists
    out = {}
    for k, v in obj.items():
        # convert non-serializable items
        try:
            json.dumps({k: v})
            out[k] = v
        except Exception:
            try:
                out[k] = str(v)
            except Exception:
                out[k] = None
    return out


def dns_records(domain: str) -> Dict[str, List[str]]:
    """Query common DNS record types. Uses dnspython resolver."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = REQUEST_TIMEOUT
    types = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]
    results = {}
    for t in types:
        try:
            answers = resolver.resolve(domain, t, lifetime=REQUEST_TIMEOUT)
            vals = []
            for a in answers:
                # convert answer to string
                vals.append(str(a).strip())
            results[t] = sorted(list(set(vals)))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            results[t] = []
        except Exception as e:
            results[t] = [f"_error_: {str(e)}"]
    return results


def query_crt_sh(domain: str) -> List[Dict[str, Any]]:
    """Query crt.sh for certificate transparency data and return JSON entries."""
    url = CRT_SH_URL.format(domain=domain)
    headers = {"User-Agent": USER_AGENT}
    try:
        r = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
        time.sleep(SLEEP_BETWEEN_HTTP)
    except Exception as e:
        return [{"error": f"crt.sh request failed: {str(e)}"}]
    if r.status_code != 200:
        return [{"error": f"crt.sh returned HTTP {r.status_code}"}]
    try:
        # crt.sh returns JSON array
        data = r.json()
        return data
    except Exception as e:
        # some times crt.sh returns HTML (rate-limit). attempt to parse HTML for clues.
        try:
            soup = BeautifulSoup(r.text, "html.parser")
            return [{"error": f"crt.sh parse error: {str(e)}", "raw_text_excerpt": soup.get_text()[:400]}]
        except Exception:
            return [{"error": "crt.sh returned non-json and could not parse."}]


def extract_unique_names_from_crt_entries(entries: List[Dict[str, Any]], domain: str) -> Set[str]:
    names = set()
    for e in entries:
        # crt.sh JSON often has 'name_value' field with newline separated names
        nv = e.get("name_value") or e.get("common_name") or ""
        if not nv:
            for v in e.values():
                if isinstance(v, str) and domain in v:
                    nv = v
                    break
        if not nv:
            continue
        for part in nv.splitlines():
            p = part.strip()
            if p and domain in p:
                # normalize wildcard
                p = p.lstrip("*.")
                names.add(p.lower())
    return names


def resolve_host_ips(host: str) -> List[str]:
    """Resolve host to IPv4 and IPv6 addresses (best-effort)."""
    ips = set()
    try:
        # getaddrinfo returns tuples with address info
        for fam, socktype, proto, canonname, sockaddr in socket.getaddrinfo(host, None):
            ip = sockaddr[0]
            ips.add(ip)
    except Exception:
        pass
    return sorted(list(ips))


def probe_http_head(host: str) -> Dict[str, Any]:
    """Make a HEAD request to host (try https:// then http://). Returns status code and headers snippet."""
    headers = {"User-Agent": USER_AGENT}
    results = {}
    for scheme in ("https://", "http://"):
        url = scheme + host
        try:
            r = requests.head(url, timeout=REQUEST_TIMEOUT, headers=headers, allow_redirects=True)
            time.sleep(SLEEP_BETWEEN_HTTP)
            results["url"] = r.url
            results["status_code"] = r.status_code
            results["server"] = r.headers.get("Server", "")
            results["content_type"] = r.headers.get("Content-Type", "")
            results["final_scheme"] = url.split(":")[0]
            results["ok"] = True
            return results
        except requests.RequestException:
            # try next scheme
            continue
    return {"ok": False}


# -----------------------
# Optional integrations (GitHub, HIBP)
# -----------------------
def github_code_search(domain: str, github_token: Optional[str] = None, per_page: int = 10) -> Dict[str, Any]:
    """Search GitHub code for occurrences of the domain. Requires token for higher rate limits."""
    headers = {"User-Agent": USER_AGENT}
    if github_token:
        headers["Authorization"] = f"token {github_token}"
    params = {"q": domain, "per_page": per_page}
    try:
        r = requests.get(GITHUB_SEARCH_URL, headers=headers, params=params, timeout=REQUEST_TIMEOUT)
        time.sleep(SLEEP_BETWEEN_HTTP)
    except Exception as e:
        return {"error": f"github request failed: {str(e)}"}
    if r.status_code != 200:
        return {"error": f"github returned HTTP {r.status_code}", "text": r.text[:400]}
    try:
        return r.json()
    except Exception as e:
        return {"error": f"github parse error: {str(e)}"}


def hibp_check_email(email: str, hibp_api_key: Optional[str] = None) -> Dict[str, Any]:
    """Check HaveIBeenPwned for breaches of an email. Requires HIBP API key (v3)."""
    if not hibp_api_key:
        return {"error": "no_hibp_key"}
    headers = {
        "User-Agent": USER_AGENT,
        "hibp-api-key": hibp_api_key,
    }
    url = HIBP_PWNED_URL.format(email=email)
    try:
        r = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
        time.sleep(SLEEP_BETWEEN_HTTP)
    except Exception as e:
        return {"error": f"hibp request failed: {str(e)}"}
    if r.status_code == 404:
        return {"breaches": []}
    if r.status_code != 200:
        return {"error": f"hibp returned HTTP {r.status_code}", "text": r.text[:400]}
    try:
        return {"breaches": r.json()}
    except Exception as e:
        return {"error": f"hibp parse error: {str(e)}"}


# -----------------------
# Orchestrator
# -----------------------
def aggregate(domain: str, github_token: Optional[str] = None, hibp_api_key: Optional[str] = None) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    # normalize domain (strip scheme, www)
    extract = tldextract.extract(domain)
    if not extract.domain:
        raise ValueError("Invalid domain provided.")
    base_domain = ".".join(part for part in [extract.domain, extract.suffix] if part)
    result["queried_domain_raw"] = domain
    result["base_domain"] = base_domain
    result["timestamp_utc"] = now_ts()

    # WHOIS
    try:
        result["whois"] = do_whois(base_domain)
    except Exception as e:
        result["whois"] = {"error": str(e)}

    # DNS
    try:
        result["dns"] = dns_records(base_domain)
    except Exception as e:
        result["dns"] = {"error": str(e)}

    # crt.sh
    try:
        crt_entries = query_crt_sh(base_domain)
        result["crt_sh_raw_count"] = len(crt_entries) if isinstance(crt_entries, list) else 0
        result["crt_sh_raw"] = crt_entries
        subdomains = extract_unique_names_from_crt_entries(crt_entries, base_domain)
        result["subdomains_from_cert_transparency"] = sorted(list(subdomains))
    except Exception as e:
        result["crt_sh_error"] = str(e)
        result["crt_sh_raw"] = []

    # Expand subdomain list: include DNS A records for base domain and names from CRT
    discovered_hosts = set()
    # Include base domain and NS records discovered
    discovered_hosts.add(base_domain)
    for t in ("A", "AAAA", "MX", "NS"):
        for v in result.get("dns", {}).get(t, []):
            if v and base_domain in v:
                discovered_hosts.add(v)
    for s in result.get("subdomains_from_cert_transparency", []):
        discovered_hosts.add(s)

    # resolve and probe hosts
    subdomain_info: Dict[str, Any] = {}
    for host in sorted(discovered_hosts):
        info: Dict[str, Any] = {}
        ips = resolve_host_ips(host)
        info["ips"] = ips
        info["http"] = probe_http_head(host) if ips else {"ok": False}
        subdomain_info[host] = info

    result["subdomains"] = subdomain_info

    # extract emails found in crt entries (email can be in reporter fields or subject)
    emails = set()
    for e in result.get("crt_sh_raw", []):
        for k, v in e.items():
            if isinstance(v, str) and "@" in v:
                # naive email extraction
                for token in v.replace(",", " ").split():
                    if "@" in token and "." in token:
                        emails.add(token.strip().strip(".,;\"'()[]"))
    result["emails_found"] = sorted(list(emails))

    # Optional: check HIBP for found emails (if key provided)
    if hibp_api_key and emails:
        result["hibp"] = {}
        for email in sorted(emails):
            result["hibp"][email] = hibp_check_email(email, hibp_api_key)

    # Optional: GitHub code search
    if github_token:
        result["github_search"] = github_code_search(base_domain, github_token)
    else:
        result["github_search_notice"] = "no_github_token_provided"

    return result


# -----------------------
# CLI
# -----------------------
def parse_args():
    p = argparse.ArgumentParser(description="Passive OSINT Aggregator (domains only)")
    p.add_argument("--domain", "-d", required=True, help="Target domain (example.com)")
    p.add_argument("--github-token", help="Optional GitHub token to run code search (higher rate limits)")
    p.add_argument("--hibp-key", help="Optional HaveIBeenPwned API key for email breach checks")
    p.add_argument("--out-prefix", help="Output filename prefix (optional)")
    return p.parse_args()


def main():
    args = parse_args()
    domain = args.domain.strip()
    try:
        print(f"[+] Gathering passive OSINT for {domain} ...")
        out = aggregate(domain, github_token=args.github_token, hibp_api_key=args.hibp_key)
    except Exception as e:
        print("Fatal error during aggregation:", str(e))
        sys.exit(2)

    prefix = args.out_prefix or f"results_{tldextract.extract(domain).domain}_{now_ts()}"
    json_path = f"{prefix}.json"
    csv_path = f"summary_{tldextract.extract(domain).domain}_{now_ts()}.csv"
    save_json(out, json_path)
    save_summary_csv(domain, out, csv_path)
    print(f"[+] Saved JSON -> {json_path}")
    print(f"[+] Saved CSV summary -> {csv_path}")
    print("[+] Done.")


if __name__ == "__main__":
    main()
