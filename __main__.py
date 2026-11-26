#!/usr/bin/env python3
"""mtool — command line entry.

    python -m mtool flood http https://target -t 200 -d 60
    python -m mtool discord nuke --token X --guild ID --all
    python -m mtool osint user handle
    python -m mtool csint org example.com
    python -m mtool opsec identity
"""

from __future__ import annotations

import argparse
import sys

from . import __version__, discord, flood, intel, opsec, store, tui


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mtool",
        description="multitool: flood, discord ops, osint, csint, opsec",
    )
    p.add_argument("--version", action="version", version=f"mtool {__version__}")
    sub = p.add_subparsers(dest="group", required=False)

    sub.add_parser("tui", help="full-screen terminal interface (default)")

    # --- flood ------------------------------------------------------------
    f = sub.add_parser("flood", help="load generation")
    fsub = f.add_subparsers(dest="cmd", required=True)

    fh = fsub.add_parser("http", help="layer 7 request flood")
    fh.add_argument("target", help="full URL")
    fh.add_argument("-t", "--threads", type=int, default=100)
    fh.add_argument("-d", "--duration", type=float, default=60.0)
    fh.add_argument("-m", "--method", default="GET")
    fh.add_argument("-b", "--body", default=None)
    fh.add_argument("--content-type", default=None)
    fh.add_argument("--proxies", default=None, help="file, one proxy per line")
    fh.add_argument("--no-bust", action="store_true", help="do not append cache-buster")
    fh.add_argument("--timeout", type=float, default=20.0)

    ft = fsub.add_parser("tcp", help="tcp connect flood")
    ft.add_argument("target", help="host:port")
    ft.add_argument("-t", "--threads", type=int, default=200)
    ft.add_argument("-d", "--duration", type=float, default=60.0)
    ft.add_argument("--timeout", type=float, default=10.0)

    fu = fsub.add_parser("udp", help="udp datagram flood")
    fu.add_argument("target", help="host:port")
    fu.add_argument("-t", "--threads", type=int, default=50)
    fu.add_argument("-d", "--duration", type=float, default=60.0)
    fu.add_argument("-s", "--size", type=int, default=1200)
    fu.add_argument("--timeout", type=float, default=10.0)

    # --- discord ----------------------------------------------------------
    d = sub.add_parser("discord", help="discord operations")
    dsub = d.add_subparsers(dest="cmd", required=True)

    dn = dsub.add_parser("nuke", help="destructive guild pass")
    dn.add_argument("--token", default=None, help="user or bot token")
    dn.add_argument("--tokens", default=None, help="file of tokens, one per line")
    dn.add_argument("--guild", required=True)
    dn.add_argument("--all", action="store_true", help="run every destruct step")
    dn.add_argument("--channels", action="store_true", help="delete channels")
    dn.add_argument("--roles", action="store_true", help="delete roles")
    dn.add_argument("--rename-roles", action="store_true", help="rename roles instead of deleting")
    dn.add_argument("--role-name", default="nuked", help="name to give every role")
    dn.add_argument("--create", type=int, default=0, help="create N channels")
    dn.add_argument("--channel-name", default="nuked")
    dn.add_argument("--spam", type=int, default=0, help="messages per new channel")
    dn.add_argument("--message", default=None, help="text to spam (default: rotating)")
    dn.add_argument("--webhooks", action="store_true")
    dn.add_argument("--ban", action="store_true")
    dn.add_argument("--kick", action="store_true")
    dn.add_argument("--rename", default=None, help="rename the guild to this")
    dn.add_argument("--concurrency", type=int, default=5)
    dn.add_argument("--mode", choices=["auto", "user", "bot"], default="auto",
                    help="how to present the token")

    dg = dsub.add_parser("guilds", help="list guilds you have admin/manage on")
    dg.add_argument("--token", default=None)
    dg.add_argument("--tokens", default=None, help="file of tokens")
    dg.add_argument("--mode", choices=["auto", "user", "bot"], default="auto")

    ddoc = dsub.add_parser("doctor", help="diagnose a token: network, mode, status")
    ddoc.add_argument("--token", default=None)
    ddoc.add_argument("--tokens", default=None, help="file of tokens")
    ddoc.add_argument("--mode", choices=["auto", "user", "bot"], default="auto")

    dch = dsub.add_parser("check", help="prove the account can act on a guild")
    dch.add_argument("--token", default=None)
    dch.add_argument("--tokens", default=None, help="file of tokens")
    dch.add_argument("--guild", required=True)
    dch.add_argument("--mode", choices=["auto", "user", "bot"], default="auto")

    dr = dsub.add_parser("raid", help="multi-token join + message pass")
    dr.add_argument("--tokens", required=True, help="file, one token per line")
    dr.add_argument("--invite", required=True, help="invite code or full URL")
    dr.add_argument("--messages", type=int, default=20)
    dr.add_argument("--channels", type=int, default=5)
    dr.add_argument("--concurrency", type=int, default=4)

    dm = dsub.add_parser("dm", help="mass direct message")
    dm.add_argument("--token", required=True)
    dm.add_argument("--targets", required=True, help="file of user ids")
    dm.add_argument("--message", required=True)
    dm.add_argument("--concurrency", type=int, default=3)

    dl = dsub.add_parser("leave", help="leave every guild")
    dl.add_argument("--token", required=True)

    dren = dsub.add_parser("rename", help="rename every guild you control")
    dren.add_argument("--token", required=True)
    dren.add_argument("--pattern", default="owned-{n}")

    dsub.add_parser("info", help="token profile + guild list").add_argument("--token", required=True)

    # --- osint ------------------------------------------------------------
    o = sub.add_parser("osint", help="open source intelligence")
    osub = o.add_subparsers(dest="cmd", required=True)
    for name, help_ in [
        ("user", "username across 40 sites"),
        ("email", "email footprint"),
        ("domain", "domain surface"),
    ]:
        s = osub.add_parser(name, help=help_)
        s.add_argument("handle")

    # --- csint ------------------------------------------------------------
    c = sub.add_parser("csint", help="corporate surface intelligence")
    csub = c.add_subparsers(dest="cmd", required=True)
    co = csub.add_parser("org", help="organization footprint")
    co.add_argument("handle")

    # --- opsec ------------------------------------------------------------
    p2 = sub.add_parser("opsec", help="operational security")
    psub = p2.add_subparsers(dest="cmd", required=True)

    pi = psub.add_parser("identity", help="generate a consistent persona")
    pi.add_argument("--seed", default=None)
    pi.add_argument("--out", default="persona")
    pi.add_argument("--no-pgp", action="store_true")

    pk = psub.add_parser("killswitch", help="write iptables killswitch scripts")
    pk.add_argument("--out", default="killswitch")

    ps = psub.add_parser("scrub", help="strip metadata recursively")
    ps.add_argument("path")

    psub.add_parser("audit", help="host posture report")

    # --- settings ---------------------------------------------------------
    st = sub.add_parser("settings", help="saved form values")
    stsub = st.add_subparsers(dest="cmd", required=True)
    stsub.add_parser("show", help="print the saved config")
    stsub.add_parser("reset", help="forget everything saved")

    return p


def settings_run(cmd: str, args) -> None:
    if cmd == "show":
        print(store.dump())
    elif cmd == "reset":
        store.clear()
        print(f"[settings] cleared {store.path()}")


DISPATCH = {
    "flood": flood.run,
    "discord": discord.run,
    "osint": intel.run,
    "csint": intel.run,
    "opsec": opsec.run,
    "settings": settings_run,
}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.group in (None, "tui"):
        return tui.run_tui()
    handler = DISPATCH.get(args.group)
    if handler is None:
        print(f"unknown group: {args.group}", file=sys.stderr)
        return 2
    try:
        handler(args.cmd, args)
    except KeyboardInterrupt:
        print("\n[mtool] interrupted", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
