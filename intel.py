"""Open-source and corporate-surface intelligence.

osint  — username enumeration, email footprint, domain/DNS surface
csint  — organization footprint: subdomains, tech stack, exposure, dork set
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import socket
from dataclasses import dataclass

import httpx

from .net import client, headers

# name, url template, exists-marker (None => status 200 means exists)
SITES: list[tuple[str, str, str | None]] = [
    ("github", "https://github.com/{u}", None),
    ("gitlab", "https://gitlab.com/{u}", None),
    ("codeberg", "https://codeberg.org/{u}", None),
    ("bitbucket", "https://bitbucket.org/{u}", None),
    ("reddit", "https://www.reddit.com/user/{u}/about.json", None),
    ("pinterest", "https://www.pinterest.com/{u}/", None),
    ("twitch", "https://www.twitch.tv/{u}", None),
    ("steam", "https://steamcommunity.com/id/{u}", "The specified profile could not be found"),
    ("telegram", "https://t.me/{u}", "tgme_page_icon"),
    ("tiktok", "https://www.tiktok.com/@{u}", None),
    ("youtube", "https://www.youtube.com/@{u}", None),
    ("soundcloud", "https://soundcloud.com/{u}", None),
    ("lastfm", "https://www.last.fm/user/{u}", None),
    ("medium", "https://medium.com/@{u}", None),
    ("devto", "https://dev.to/{u}", None),
    ("hackernews", "https://news.ycombinator.com/user?id={u}", "No such user"),
    ("lobsters", "https://lobste.rs/~{u}", None),
    ("keybase", "https://keybase.io/{u}", None),
    ("npm", "https://www.npmjs.com/~{u}", None),
    ("pypi", "https://pypi.org/user/{u}/", None),
    ("dockerhub", "https://hub.docker.com/v2/users/{u}/", None),
    ("itch", "https://{u}.itch.io/", None),
    ("patreon", "https://www.patreon.com/{u}", "Sorry, this page could not be found"),
    ("kofi", "https://ko-fi.com/{u}", None),
    ("buymeacoffee", "https://www.buymeacoffee.com/{u}", None),
    ("linktree", "https://linktr.ee/{u}", None),
    ("aboutme", "https://about.me/{u}", None),
    ("behance", "https://www.behance.net/{u}", None),
    ("dribbble", "https://dribbble.com/{u}", None),
    ("flickr", "https://www.flickr.com/people/{u}", None),
    ("vimeo", "https://vimeo.com/{u}", None),
    ("goodreads", "https://www.goodreads.com/{u}", None),
    ("letterboxd", "https://letterboxd.com/{u}/", None),
    ("chess", "https://api.chess.com/pub/player/{u}", None),
    ("lichess", "https://lichess.org/api/user/{u}", None),
    ("roblox", "https://www.roblox.com/users/profile?username={u}", "Page cannot be found"),
    ("mastodon", "https://mastodon.social/@{u}", None),
    ("gravatar", "https://en.gravatar.com/{u}.json", None),
    ("replit", "https://replit.com/@{u}", "Page not found"),
    ("huggingface", "https://huggingface.co/{u}", None),
]


async def _check_site(c: httpx.AsyncClient, name: str, tmpl: str, marker: str | None, user: str) -> tuple[str, str]:
    url = tmpl.format(u=user)
    try:
        r = await c.get(url, headers=headers(), timeout=12.0)
    except Exception:
        return name, "error"
    body = r.text[:200_000]
    if marker is not None:
        # marker present => exists for "not found" text patterns
        if "could not be found" in marker.lower() or "no such" in marker.lower() or "not found" in marker.lower():
            return name, "absent" if marker.lower() in body.lower() else "present"
        return name, "present" if marker in body else "absent"
    if r.status_code == 200:
        return name, "present"
    if r.status_code in (404, 410):
        return name, "absent"
    return name, f"http{r.status_code}"


async def username(user: str, concurrency: int = 25) -> None:
    print(f"[osint] username scan: {user} across {len(SITES)} sites\n", flush=True)
    sem = asyncio.Semaphore(concurrency)
    found: list[str] = []

    async with client(http2=True) as c:
        async def one(site):
            async with sem:
                n, status = await _check_site(c, *site, user)
                if status == "present":
                    found.append(n)
                    print(f"  [+] {n:14s} {site[1].format(u=user)}", flush=True)
                elif status not in ("absent",):
                    print(f"  [~] {n:14s} {status}", flush=True)

        await asyncio.gather(*(one(s) for s in SITES), return_exceptions=True)

    print(f"\n[osint] {len(found)} present: {', '.join(sorted(found)) or 'none'}", flush=True)


async def email(addr: str) -> None:
    print(f"[osint] email: {addr}\n", flush=True)
    local, _, domain = addr.partition("@")
    md5 = hashlib.md5(addr.strip().lower().encode()).hexdigest()

    async with client() as c:
        # gravatar
        try:
            r = await c.get(f"https://en.gravatar.com/{md5}.json")
            if r.status_code == 200:
                prof = r.json().get("entry", [{}])[0]
                print(f"  [+] gravatar: {prof.get('displayName','?')} "
                      f"{prof.get('profileUrl','')}", flush=True)
                for acct in prof.get("accounts", [])[:10]:
                    print(f"      linked: {acct.get('shortname')} -> {acct.get('url')}", flush=True)
            else:
                print("  [-] gravatar: none", flush=True)
        except Exception as e:
            print(f"  [!] gravatar: {e}", flush=True)

        # MX
        try:
            mx = await asyncio.to_thread(_mx, domain)
            print(f"  [+] mx: {', '.join(mx) if mx else 'none'}", flush=True)
        except Exception:
            print("  [!] mx: lookup failed", flush=True)

        # disposable heuristic
        disp = await _is_disposable(c, domain)
        print(f"  [{'!' if disp else '+'}] disposable: {disp}", flush=True)

        # microsoft/office tenant probe
        try:
            r = await c.get(
                "https://login.microsoftonline.com/getuserrealm.srf",
                params={"login": addr, "json": "1"},
            )
            if r.status_code == 200:
                data = r.json()
                print(f"  [+] m365 namespace: {data.get('NameSpaceType','unknown')}", flush=True)
        except Exception:
            pass

    print("\n[osint] next: HIBP (paid key), holehe-style site sweep, "
          "Have I Been Sold paste checks", flush=True)


async def _is_disposable(c: httpx.AsyncClient, domain: str) -> bool:
    try:
        r = await c.get(
            "https://raw.githubusercontent.com/disposable-email-domains/"
            "disposable-email-domains/master/disposable_email_blocklist.conf",
            timeout=10.0,
        )
        if r.status_code == 200:
            return domain.lower() in {l.strip() for l in r.text.splitlines()}
    except Exception:
        pass
    return False


def _mx(domain: str) -> list[str]:
    try:
        import dns.resolver  # dnspython optional
        return sorted(str(r.exchange).rstrip(".") for r in dns.resolver.resolve(domain, "MX"))
    except Exception:
        return []


async def domain(target: str) -> None:
    target = target.replace("https://", "").replace("http://", "").split("/")[0]
    print(f"[osint] domain: {target}\n", flush=True)
    async with client() as c:
        # A / AAAA
        try:
            infos = await asyncio.to_thread(socket.getaddrinfo, target, None)
            ips = sorted({i[4][0] for i in infos})
            print(f"  [+] A/AAAA: {', '.join(ips)}", flush=True)
        except Exception as e:
            print(f"  [!] dns: {e}", flush=True)

        # crt.sh
        subs = await _crtsh(c, target)
        print(f"  [+] crt.sh subdomains: {len(subs)}", flush=True)
        for s in sorted(subs)[:40]:
            print(f"      {s}", flush=True)
        if len(subs) > 40:
            print(f"      ... {len(subs)-40} more", flush=True)

        # headers
        try:
            r = await c.get(f"https://{target}", headers=headers(), timeout=15.0)
            print(f"  [+] status: {r.status_code}", flush=True)
            for k in ("server", "x-powered-by", "content-type", "cf-ray", "x-vercel-id"):
                if k in r.headers:
                    print(f"      {k}: {r.headers[k]}", flush=True)
        except Exception as e:
            print(f"  [!] https: {e}", flush=True)


async def _crtsh(c: httpx.AsyncClient, target: str) -> set[str]:
    try:
        r = await c.get(
            "https://crt.sh/",
            params={"q": f"%.{target}", "output": "json"},
            timeout=40.0,
        )
        if r.status_code != 200:
            return set()
        out = set()
        for row in r.json():
            for name in str(row.get("name_value", "")).split("\n"):
                name = name.strip().lower().lstrip("*.")
                if name.endswith(target) and "@" not in name:
                    out.add(name)
        return out
    except Exception:
        return set()


# --- csint: organization footprint ---------------------------------------

DORK_TEMPLATES = [
    ('site:{d}', 'indexed surface'),
    ('site:{d} ext:pdf OR ext:doc OR ext:xls', 'documents'),
    ('site:{d} inurl:admin OR inurl:login OR inurl:dashboard', 'control panels'),
    ('site:{d} "index of /"', 'open directory listings'),
    ('site:{d} ext:env OR ext:sql OR ext:bak OR ext:log', 'exposed config/backups'),
    ('site:{d} "api_key" OR "apikey" OR "secret"', 'leaked keys in pages'),
    ('site:pastebin.com "{d}"', 'paste exposure'),
    ('site:github.com "{d}" password OR token', 'repo secret leaks'),
    ('"{d}" email "@{d}"', 'employee emails'),
    ('"{d}" filetype:pdf confidential', 'confidential docs'),
]


async def org(target: str) -> None:
    """Corporate surface: infrastructure, stack, people, exposure, dorks."""
    t = target.replace("https://", "").replace("http://", "").split("/")[0]
    print(f"[csint] organization footprint: {t}\n", flush=True)

    subs: set[str] = set()
    async with client() as c:
        subs = await _crtsh(c, t)
        print(f"== infrastructure ==\n  subdomains (crt.sh): {len(subs)}", flush=True)
        for s in sorted(subs)[:60]:
            print(f"    {s}", flush=True)

        # live probe of a sample
        probe = sorted(subs)[:25]
        live: list[tuple[str, int, str]] = []
        sem = asyncio.Semaphore(10)

        async def probe_one(h: str) -> None:
            async with sem:
                try:
                    r = await c.get(f"https://{h}", headers=headers(), timeout=10.0)
                    live.append((h, r.status_code, r.headers.get("server", "?")))
                except Exception:
                    pass

        await asyncio.gather(*(probe_one(h) for h in probe), return_exceptions=True)
        print(f"\n  live hosts (sampled {len(probe)}): {len(live)}", flush=True)
        for h, code, srv in sorted(live):
            print(f"    {code}  {h:45s} {srv}", flush=True)

        # tech fingerprint on apex
        print("\n== technology ==", flush=True)
        try:
            r = await c.get(f"https://{t}", headers=headers(), timeout=15.0)
            hit = _fingerprint(r)
            for k, v in hit.items():
                print(f"  {k}: {v}", flush=True)
            if not hit:
                print("  no strong signals", flush=True)
        except Exception as e:
            print(f"  probe failed: {e}", flush=True)

        # exposure files
        print("\n== exposure checks ==", flush=True)
        for path in ("/.git/config", "/.env", "/robots.txt", "/sitemap.xml",
                     "/.well-known/security.txt", "/server-status", "/actuator/env",
                     "/wp-config.php.bak", "/backup.zip", "/.DS_Store"):
            try:
                r = await c.get(f"https://{t}{path}", headers=headers(), timeout=8.0)
                if r.status_code in (200, 301, 302, 403):
                    note = ""
                    if path == "/.env" and r.status_code == 200 and "=" in r.text:
                        note = f"  <-- {len(r.text.splitlines())} lines of key=value"
                    if path == "/.git/config" and "repositoryformatversion" in r.text:
                        note = "  <-- git repo exposed"
                    print(f"  {r.status_code}  {path}{note}", flush=True)
            except Exception:
                pass

        # people pattern
        print("\n== people ==", flush=True)
        apex = t.split(".")[0]
        patterns = [
            f"first.last@{t}", f"firstlast@{t}", f"f.last@{t}",
            f"first@{t}", f"firstl@{t}", f"flast@{t}",
        ]
        print("  likely email patterns:", flush=True)
        for p in patterns:
            print(f"    {p}", flush=True)
        print(f"  linkedin: site:linkedin.com/in \"{apex}\"", flush=True)
        print(f"  hunter:   https://hunter.io/search/{t}", flush=True)

        # dorks
        print("\n== dork set ==", flush=True)
        for tmpl, why in DORK_TEMPLATES:
            print(f"  [{why}]", flush=True)
            print(f"    {tmpl.format(d=t)}", flush=True)

    print("\n[csint] done. feed the dork set into the search engine of choice.", flush=True)


def _fingerprint(r: httpx.Response) -> dict[str, str]:
    out: dict[str, str] = {}
    h = r.headers
    if "server" in h:
        out["server"] = h["server"]
    if "x-powered-by" in h:
        out["x-powered-by"] = h["x-powered-by"]
    if "cf-ray" in h:
        out["cdn"] = "cloudflare"
    if "x-vercel-id" in h:
        out["cdn"] = "vercel"
    if "x-amz-cf-id" in h:
        out["cdn"] = "cloudfront"
    if "x-github-request-id" in h:
        out["hosting"] = "github pages"
    if "x-shopify-stage" in h:
        out["platform"] = "shopify"
    body = r.text[:120_000].lower()
    marks = {
        "wp-content": "wordpress",
        "drupal": "drupal",
        "__next_data__": "next.js",
        "_nuxt": "nuxt",
        "ng-version": "angular",
        "react": "react",
        "shopify": "shopify",
        "squarespace": "squarespace",
        "wix.com": "wix",
        "hubspot": "hubspot",
        "gtag(": "google analytics",
        "googletagmanager": "gtm",
        "cloudflareinsights": "cloudflare insights",
        "recaptcha": "recaptcha",
        "sentry": "sentry",
    }
    for needle, name in marks.items():
        if needle in body:
            out.setdefault("frontend", name)
            out.setdefault(name.replace(" ", "_"), "yes")
    return out


def run(cmd: str, args) -> None:
    if cmd == "user":
        asyncio.run(username(args.handle))
    elif cmd == "email":
        asyncio.run(email(args.handle))
    elif cmd == "domain":
        asyncio.run(domain(args.handle))
    elif cmd == "org":
        asyncio.run(org(args.handle))
