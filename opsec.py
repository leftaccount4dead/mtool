"""Operational security: identity generation, killswitch, metadata scrub, posture audit.

identity   — a consistent persona plus a real PGP keypair
killswitch — iptables ruleset that drops all traffic outside the VPN interface
scrub      — recursive metadata strip via exiftool
audit      — host posture report
"""

from __future__ import annotations

import hashlib
import os
import random
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

FIRST = ["Marcus", "Elias", "Rowan", "Dorian", "Silas", "Wren", "Arden",
         "Maren", "Theo", "Corvin", "Lena", "Ines", "Nadia", "Petra", "Vesna"]
LAST = ["Vasquez", "Ferreira", "Lindqvist", "Okonkwo", "Castellan", "Hollis",
        "Renner", "Deveraux", "Alvarado", "Sokolov", "Marchetti", "Brennan"]
CITIES = [
    ("Austin, TX", "78701"), ("Portland, OR", "97205"), ("Denver, CO", "80202"),
    ("Asheville, NC", "28801"), ("Minneapolis, MN", "55401"), ("Pittsburgh, PA", "15222"),
    ("Boise, ID", "83702"), ("Richmond, VA", "23219"),
]
STREETS = ["Alder", "Birch", "Cedar", "Dover", "Elm", "Fulton", "Granite", "Hollis", "Juniper"]
SUFFIX = ["St", "Ave", "Ln", "Rd", "Ct", "Way"]
MAIL = ["proton.me", "tuta.io", "tuta.com", "cock.li", "mailfence.com"]
ALIAS_STYLE = ["{f}.{l}", "{f}{l}", "{f}_{l}", "{f}.{li}", "{fi}{l}"]


@dataclass
class Identity:
    first: str
    last: str
    alias: str
    email: str
    dob: str
    address: str
    city: str
    zip: str
    phone: str

    def render(self) -> str:
        return (
            f"name      {self.first} {self.last}\n"
            f"alias     {self.alias}\n"
            f"email     {self.email}\n"
            f"dob       {self.dob}\n"
            f"address   {self.address}\n"
            f"city      {self.city} {self.zip}\n"
            f"phone     {self.phone}\n"
        )


def _seed(seed: str | None) -> random.Random:
    if seed:
        return random.Random(hashlib.sha256(seed.encode()).hexdigest())
    return random.Random(os.urandom(16))


def gen_identity(seed: str | None = None, mail_provider: str = "proton.me") -> Identity:
    r = _seed(seed)
    first, last = r.choice(FIRST), r.choice(LAST)
    style = r.choice(ALIAS_STYLE)
    alias = style.format(
        f=first.lower(), l=last.lower(), li=last.lower()[0],
        fi=first.lower()[0],
    )
    if r.random() < 0.4:
        alias += str(r.randint(11, 99))
    city, zc = r.choice(CITIES)
    addr = f"{r.randint(100, 9800)} {r.choice(STREETS)} {r.choice(SUFFIX)}"
    dob = f"{r.randint(1982, 2003)}-{r.randint(1,12):02d}-{r.randint(1,28):02d}"
    area = r.choice(["212", "305", "312", "415", "503", "512", "617", "702",
                     "713", "801", "904", "919", "971", "608", "414"])
    phone = f"+1 ({area}) {r.randint(200, 999)}-{r.randint(1000, 9999)}"
    return Identity(
        first=first, last=last, alias=alias,
        email=f"{alias}@{mail_provider}",
        dob=dob, address=addr, city=city, zip=zc, phone=phone,
    )


def identity(seed: str | None, out_dir: str, pgp: bool) -> None:
    ident = gen_identity(seed)
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    (d / "identity.txt").write_text(ident.render())

    notes = f"""PERSONA: {ident.alias}
=====================

{ident.render()}

Consistency rules
-----------------
- Use this exact dob, city, and zip on every signup. Mismatches link personas.
- One browser profile per persona. Never reuse a cookie jar.
- Register the email over Tor or a VPN node in {ident.city.split(',')[1].strip()}.
- No personal photos. A generated portrait that matches the dob age.
- Never log in from the same IP twice in a row if the persona is high value.
- Keep this file on an encrypted volume, not in Documents.

Email providers that accept signup over Tor
-------------------------------------------
- proton.me (no phone, Tor accepted with captcha)
- tuta.io   (no phone, invite sometimes gated)
- mailfence.com (no phone)

Backup/recovery
---------------
- Recovery email: a second persona, never the primary.
- Never add a phone number. Phone is the strongest cross-link.
"""
    (d / "notes.txt").write_text(notes)

    if pgp:
        _make_pgp(d, ident)

    print(f"[opsec] persona written to {d}/")
    print(ident.render())
    print("[opsec] cropped to the rail. use the same numbers every time.")


def _make_pgp(d: Path, ident: Identity) -> None:
    if shutil.which("gpg") is None:
        print("[opsec] gpg not installed — keygen skipped", flush=True)
        return
    params = f"""%echo Generating {ident.alias} key
Key-Type: RSA
Key-Length: 4096
Subkey-Type: RSA
Subkey-Length: 4096
Name-Real: {ident.first} {ident.last}
Name-Email: {ident.email}
Expire-Date: 2y
%no-protection
%commit
%echo done
"""
    pf = d / "pgp-params.txt"
    pf.write_text(params)
    env = {**os.environ, "GNUPGHOME": str(d / "gnupg")}
    (d / "gnupg").mkdir(mode=0o700, exist_ok=True)
    try:
        with (d / "gpg.log").open("wb") as log:
            subprocess.run(
                ["gpg", "--batch", "--gen-key", str(pf)],
                env=env, stdout=log, stderr=log, check=True, timeout=180,
            )
        print(f"[opsec] pgp keypair in {d}/gnupg")
    except Exception as e:
        print(f"[opsec] pgp keygen failed: {e}")


KILLSWITCH = """#!/bin/bash
# WireGuard killswitch. Run as root.
# Drop everything, allow only the tunnel, allow the tunnel's handshake out.
set -euo pipefail
IFACE="${1:-wg0}"
PORT="${2:-51820}"
ENDPOINT_IP="${3:-}"

echo "[*] engaging killswitch on $IFACE"

# Persist nothing across boots unless you add iptables-save yourself.
iptables -F
iptables -X
iptables -t nat -F
iptables -t nat -X

iptables -P INPUT   DROP
iptables -P FORWARD DROP
iptables -P OUTPUT  DROP

# loopback
iptables -A INPUT  -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# established flows on the tunnel only
iptables -A INPUT  -i "$IFACE" -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -o "$IFACE" -j ACCEPT

# wireguard handshake to the configured endpoint
if [ -n "$ENDPOINT_IP" ]; then
  iptables -A OUTPUT -d "$ENDPOINT_IP" -p udp --dport "$PORT" -j ACCEPT
else
  echo "[!] no endpoint IP given — handshake will fail"
  echo "    usage: $0 wg0 51820 203.0.113.7"
fi

# DNS only through the tunnel (comment out if using a local resolver over wg)
iptables -A OUTPUT -o "$IFACE" -p udp --dport 53 -j ACCEPT
iptables -A OUTPUT -o "$IFACE" -p tcp --dport 53 -j ACCEPT

echo "[*] killswitch armed. only $IFACE survives."
echo "[*] to disarm:"
echo "    iptables -F && iptables -P INPUT ACCEPT && iptables -P OUTPUT ACCEPT && iptables -P FORWARD ACCEPT"

# verification
echo "[*] verifying:"
curl -s --max-time 5 https://ifconfig.me || echo "    no egress (expected if tunnel is down)"
echo
"""

KILLSWITCH_OFF = """#!/bin/bash
# Disarm the killswitch.
set -euo pipefail
iptables -F
iptables -X
iptables -t nat -F
iptables -t nat -X
iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT
echo "[*] killswitch down. you are naked."
"""


def killswitch(out_dir: str) -> None:
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    on = d / "killswitch-on.sh"
    off = d / "killswitch-off.sh"
    on.write_text(KILLSWITCH)
    off.write_text(KILLSWITCH_OFF)
    on.chmod(0o755)
    off.chmod(0o755)
    print(f"[opsec] {on}")
    print(f"[opsec] {off}")
    print("[opsec] sudo ./killswitch-on.sh wg0 51820 <endpoint-ip>")


def scrub(path: str) -> None:
    p = Path(path)
    if not p.exists():
        print(f"[opsec] no such path: {p}")
        return
    if shutil.which("exiftool") is None:
        print("[opsec] exiftool missing — apt install libimage-exiftool-perl")
        print("[opsec] fallback: matcha -i path -r -m  # if installed")
        return
    cmd = ["exiftool", "-all=", "-overwrite_original", "-r", "-q"]
    files = [p] if p.is_file() else list(p.rglob("*"))
    files = [f for f in files if f.is_file()]
    print(f"[opsec] stripping metadata from {len(files)} files", flush=True)
    for f in files:
        try:
            subprocess.run(cmd + [str(f)], check=False, capture_output=True, timeout=60)
        except Exception:
            pass
    print("[opsec] done")


def audit() -> None:
    print("[opsec] host posture\n")
    findings: list[tuple[str, bool, str]] = []

    # vpn interface present
    ifaces = os.listdir("/sys/class/net") if Path("/sys/class/net").exists() else []
    vpn = [i for i in ifaces if i.startswith(("wg", "tun", "tap", "utun"))]
    findings.append(("vpn interface", bool(vpn), ", ".join(vpn) if vpn else "none detected"))
    findings.append(("tor", shutil.which("tor") is not None, shutil.which("tor") or "not installed"))
    findings.append(("gpg", shutil.which("gpg") is not None, shutil.which("gpg") or "missing"))
    findings.append(("exiftool", shutil.which("exiftool") is not None, shutil.which("exiftool") or "missing"))

    # dns resolver
    resolv = Path("/etc/resolv.conf")
    dns = []
    if resolv.exists():
        for line in resolv.read_text().splitlines():
            if line.startswith("nameserver"):
                dns.append(line.split()[1])
    findings.append(("dns", True, ", ".join(dns) or "unknown"))
    private_dns = {"1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112"}
    hit = set(dns) & private_dns
    findings.append(("dns privacy", bool(hit),
                     "public resolver in use" if hit else "system/ISP resolver — verify on dnsleaktest.com"))

    # firewall
    def has(cmd: str) -> bool:
        return shutil.which(cmd) is not None

    findings.append(("iptables", has("iptables"), "present" if has("iptables") else "missing"))
    findings.append(("ufw", has("ufw"), "present" if has("ufw") else "missing"))

    # mac randomization: look at active interface vendor locally-administered bit
    mac_rand = "unknown"
    if vpn:
        pass
    for i in ifaces:
        try:
            mac = Path(f"/sys/class/net/{i}/address").read_text().strip()
            if mac and mac != "00:00:00:00:00:00":
                second = int(mac.split(":")[0], 16)
                if second & 0x02:
                    mac_rand = f"{i}: randomized"
                    break
        except Exception:
            pass
    findings.append(("mac randomization", "randomized" in mac_rand, mac_rand))

    # browser / telemetry hints
    findings.append(("firejail", has("firejail"), "present" if has("firejail") else "missing"))

    for name, ok, detail in findings:
        mark = "OK " if ok else "-- "
        print(f"  {mark}{name:18s} {detail}")

    print("\n[opsec] identity separation checklist")
    for line in [
        "one browser profile per persona",
        "no phone number on any persona account",
        "recovery email is a second persona",
        "never reuse an avatar between personas",
        "signup IP node matches the persona's city",
        "killswitch armed before any persona action",
        "metadata stripped before any upload",
    ]:
        print(f"  [ ] {line}")


def run(cmd: str, args) -> None:
    if cmd == "identity":
        identity(args.seed, args.out, not args.no_pgp)
    elif cmd == "killswitch":
        killswitch(args.out)
    elif cmd == "scrub":
        scrub(args.path)
    elif cmd == "audit":
        audit()
