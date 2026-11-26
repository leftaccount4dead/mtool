"""mtool.tui — full-screen terminal interface.

Navigation is a stack: Main -> module -> form -> live output. Esc pops one
level. Arrow keys move, Tab/Shift-Tab jump fields, Enter activates, Ctrl-X
cancels a running task, Ctrl-C quits from anywhere.

Long-running commands execute on a worker thread; their stdout is captured
line by line into a ring buffer that the UI drains without blocking.
"""

from __future__ import annotations

import curses
import queue
import sys
import threading
import time
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

from . import __version__, discord, flood, intel, net, opsec, store

DONE = object()


def f(name, label, kind="text", default="", choices=None, optional=False, hint=""):
    return {
        "name": name,
        "label": label,
        "kind": kind,
        "default": default,
        "choices": choices or [],
        "optional": optional,
        "hint": hint,
    }


COMMANDS: dict[str, dict] = {
    "flood": {
        "title": "Flood",
        "blurb": "layer 7 and layer 4 load generation",
        "items": [
            {
                "name": "HTTP flood",
                "cmd": "http",
                "desc": "request flood with method + body control",
                "fields": [
                    f("target", "Target URL", hint="https://example.com"),
                    f("threads", "Connections", "int", 100),
                    f("duration", "Duration (s)", "float", 60.0),
                    f("method", "Method", "choice", "GET",
                      ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]),
                    f("body", "Body", optional=True),
                    f("content_type", "Content-Type", optional=True,
                      hint="application/json"),
                    f("proxies", "Proxy file", optional=True, hint="one per line"),
                    f("no_bust", "Disable cache buster", "bool", False),
                    f("timeout", "Timeout (s)", "float", 20.0),
                ],
            },
            {
                "name": "TCP flood",
                "cmd": "tcp",
                "desc": "connect flood, no root needed",
                "fields": [
                    f("target", "Host:port", hint="example.com:80"),
                    f("threads", "Connections", "int", 200),
                    f("duration", "Duration (s)", "float", 60.0),
                    f("timeout", "Timeout (s)", "float", 10.0),
                ],
            },
            {
                "name": "UDP flood",
                "cmd": "udp",
                "desc": "datagram flood to one port",
                "fields": [
                    f("target", "Host:port", hint="example.com:53"),
                    f("threads", "Workers", "int", 50),
                    f("duration", "Duration (s)", "float", 60.0),
                    f("size", "Payload bytes", "int", 1200),
                    f("timeout", "Timeout (s)", "float", 10.0),
                ],
            },
        ],
    },
    "discord": {
        "title": "Discord",
        "blurb": "v10 REST operations",
        "items": [
            {
                "name": "Pick server & nuke",
                "cmd": "nuke",
                "flow": "guilds",
                "store": "nuke-pick",
                "desc": "list admin guilds, choose one, configure, fire",
                "fields": [
                    f("token", "Token", "secret",
                      hint="user token or bot token"),
                    f("mode", "Token type", "choice", "auto",
                      ["auto", "user", "bot"]),
                ],
            },
            {
                "name": "Token info",
                "cmd": "info",
                "desc": "identity + guild list + perms",
                "fields": [f("token", "Token", "secret")],
            },
            {
                "name": "Nuke guild",
                "cmd": "nuke",
                "desc": "destructive pass on a guild you control",
                "fields": [
                    f("token", "Token", "secret"),
                    f("mode", "Token type", "choice", "auto",
                      ["auto", "user", "bot"]),
                    f("tokens", "Extra tokens file", optional=True,
                      hint="more accounts, one per line"),
                    f("guild", "Guild ID"),
                    f("rename", "Rename guild to", optional=True,
                      hint="blank = leave name"),
                    f("message", "Spam message", optional=True,
                      hint="blank = rotating set"),
                    f("role_name", "Role rename name", "text", "nuked"),
                    f("all", "Run every step", "bool", False),
                    f("channels", "Delete channels", "bool", False),
                    f("roles", "Delete roles", "bool", False),
                    f("rename_roles", "Rename roles", "bool", False),
                    f("create", "Create channels", "int", 0),
                    f("channel_name", "Channel name", "text", "nuked"),
                    f("spam", "Messages per channel", "int", 0),
                    f("webhooks", "Webhook spam", "bool", False),
                    f("ban", "Ban all members", "bool", False),
                    f("kick", "Kick all members", "bool", False),
                    f("concurrency", "Concurrency", "int", 5),
                ],
            },
            {
                "name": "Check server perms",
                "cmd": "check",
                "desc": "prove the account can act on a guild before nuking",
                "fields": [
                    f("token", "Token", "secret"),
                    f("mode", "Token type", "choice", "auto",
                      ["auto", "user", "bot"]),
                    f("guild", "Guild ID"),
                ],
            },
            {
                "name": "Raid",
                "cmd": "raid",
                "desc": "multi-token join + message pass",
                "fields": [
                    f("tokens", "Token file", hint="one per line"),
                    f("invite", "Invite", hint="discord.gg/xxxx"),
                    f("messages", "Messages per channel", "int", 20),
                    f("channels", "Channels per token", "int", 5),
                    f("concurrency", "Concurrency", "int", 4),
                ],
            },
            {
                "name": "Mass DM",
                "cmd": "dm",
                "desc": "direct message a list of user ids",
                "fields": [
                    f("token", "Token", "secret"),
                    f("targets", "User id file"),
                    f("message", "Message"),
                    f("concurrency", "Concurrency", "int", 3),
                ],
            },
            {
                "name": "Leave all",
                "cmd": "leave",
                "desc": "leave every guild this token is in",
                "fields": [f("token", "Token", "secret")],
            },
            {
                "name": "Rename all",
                "cmd": "rename",
                "desc": "rename every guild you own",
                "fields": [
                    f("token", "Token", "secret"),
                    f("pattern", "Pattern", "text", "owned-{n}"),
                ],
            },
        ],
    },
    "osint": {
        "title": "OSINT",
        "blurb": "open source intelligence",
        "items": [
            {
                "name": "Username",
                "cmd": "user",
                "desc": "41 sites, parallel",
                "fields": [f("handle", "Username")],
            },
            {
                "name": "Email",
                "cmd": "email",
                "desc": "gravatar, MX, disposable, M365 tenant",
                "fields": [f("handle", "Email address", hint="a@b.com")],
            },
            {
                "name": "Domain",
                "cmd": "domain",
                "desc": "DNS, crt.sh, headers",
                "fields": [f("handle", "Domain", hint="example.com")],
            },
        ],
    },
    "csint": {
        "title": "CSINT",
        "blurb": "corporate surface intelligence",
        "items": [
            {
                "name": "Organization footprint",
                "cmd": "org",
                "desc": "subdomains, stack, exposure, dorks",
                "fields": [f("handle", "Domain", hint="example.com")],
            },
        ],
    },
    "opsec": {
        "title": "Opsec",
        "blurb": "identity and posture",
        "items": [
            {
                "name": "Generate persona",
                "cmd": "identity",
                "desc": "consistent identity + PGP keypair",
                "fields": [
                    f("seed", "Seed", optional=True, hint="blank = random"),
                    f("out", "Output dir", "text", "persona"),
                    f("no_pgp", "Skip PGP keygen", "bool", False),
                ],
            },
            {
                "name": "Write killswitch",
                "cmd": "killswitch",
                "desc": "iptables on/off scripts",
                "fields": [f("out", "Output dir", "text", "killswitch")],
            },
            {
                "name": "Scrub metadata",
                "cmd": "scrub",
                "desc": "recursive exiftool strip",
                "fields": [f("path", "Path", hint="~/Pictures")],
            },
            {
                "name": "Posture audit",
                "cmd": "audit",
                "desc": "host security report",
                "fields": [],
            },
        ],
    },
}

HANDLERS = {
    "flood": flood.run,
    "discord": discord.run,
    "osint": intel.run,
    "csint": intel.run,
    "opsec": opsec.run,
}


# --------------------------------------------------------------------------
# output capture


class _QueueWriter:
    """Minimal stdout replacement that splits on newlines into a queue."""

    def __init__(self, q: queue.SimpleQueue) -> None:
        self.q = q
        self.buf = ""

    def write(self, s: str) -> int:
        self.buf += s
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            self.q.put(line)
        return len(s)

    def flush(self) -> None:
        if self.buf:
            self.q.put(self.buf)
            self.buf = ""

    def isatty(self) -> bool:
        return False


# --------------------------------------------------------------------------
# key decoding
#
# ncurses keypad() mis-parses multi-byte sequences when a read timeout is
# active: ESC arrives, the timeout fires, and the arrow is lost. We read raw
# bytes and decode them here instead, which keeps arrow keys and Esc distinct
# and works the same on every terminal.

KEY_TIMEOUT = 60

_ARROWS = {
    "A": curses.KEY_UP, "B": curses.KEY_DOWN, "C": curses.KEY_RIGHT,
    "D": curses.KEY_LEFT, "H": curses.KEY_HOME, "F": curses.KEY_END,
    "Z": curses.KEY_BTAB,
}
_TILDE = {
    "1": curses.KEY_HOME, "2": curses.KEY_IC, "3": curses.KEY_DC,
    "4": curses.KEY_END, "5": curses.KEY_PPAGE, "6": curses.KEY_NPAGE,
    "7": curses.KEY_HOME, "8": curses.KEY_END,
    "A": curses.KEY_UP, "B": curses.KEY_DOWN,
    "C": curses.KEY_RIGHT, "D": curses.KEY_LEFT,
}


def _decode_esc(seq: list[int]) -> int:
    if not seq:
        return 27
    if seq[0] == ord("O") and len(seq) >= 2:
        return _ARROWS.get(chr(seq[1]), 27)
    if seq[0] == ord("["):
        body = seq[1:]
        if not body:
            return 27
        last = chr(body[-1])
        if last == "~":
            num = "".join(chr(b) for b in body[:-1] if 48 <= b <= 57)
            return _TILDE.get(num, 27)
        if last in _ARROWS:
            return _ARROWS[last]
    return 27


def read_key(scr, esc_window: float = 0.06) -> int:
    ch = scr.getch()
    if ch != 27:
        return ch
    seq: list[int] = []
    scr.timeout(8)
    deadline = time.monotonic() + esc_window
    while time.monotonic() < deadline:
        c = scr.getch()
        if c == -1:
            if seq:
                break
            continue
        seq.append(c)
        if len(seq) == 1 and c not in (ord("["), ord("O")):
            break
        if len(seq) >= 2 and seq[0] == ord("[") and not (
            48 <= c <= 57 or c in (59, ord(";"))
        ):
            break
        if len(seq) >= 8:
            break
    scr.timeout(KEY_TIMEOUT)
    return _decode_esc(seq)


# --------------------------------------------------------------------------
# fields


@dataclass
class Field:
    spec: dict
    value: Any
    error: str = ""

    @classmethod
    def build(cls, spec: dict) -> "Field":
        default = spec["default"]
        if spec["kind"] == "bool":
            value: Any = bool(default)
        elif spec["kind"] == "choice":
            value = default or spec["choices"][0]
        else:
            value = str(default)
        return cls(spec=spec, value=value)

    @property
    def kind(self) -> str:
        return self.spec["kind"]

    @property
    def label(self) -> str:
        return self.spec["label"]

    @property
    def hint(self) -> str:
        return self.spec.get("hint", "")

    def display(self) -> str:
        if self.kind == "bool":
            return "[x] on" if self.value else "[ ] off"
        if self.kind == "choice":
            return f"‹ {self.value} ›"
        if self.kind == "secret":
            s = str(self.value)
            if not s:
                return ""
            return "*" * min(len(s), 24) + (f"  ({len(s)} chars)" if len(s) > 24 else "")
        return str(self.value)

    def type_char(self, ch: int) -> None:
        if self.kind in ("bool", "choice"):
            return
        if 32 <= ch <= 126 or ch in (9,):
            if ch != 9:
                self.value = str(self.value) + chr(ch)

    def backspace(self) -> None:
        if self.kind in ("bool", "choice"):
            return
        self.value = str(self.value)[:-1]

    def cycle(self, direction: int) -> None:
        if self.kind == "bool":
            self.value = not self.value
        elif self.kind == "choice":
            opts = self.spec["choices"]
            i = opts.index(self.value) if self.value in opts else 0
            self.value = opts[(i + direction) % len(opts)]

    def coerce(self) -> Any:
        if self.kind == "bool":
            return bool(self.value)
        if self.kind == "int":
            return int(str(self.value).strip())
        if self.kind == "float":
            return float(str(self.value).strip())
        s = str(self.value).strip()
        if self.spec.get("optional") and s == "":
            return None
        return s

    def validate(self) -> str | None:
        if self.kind in ("int", "float"):
            raw = str(self.value).strip()
            if not raw:
                return "required"
            try:
                int(raw) if self.kind == "int" else float(raw)
            except ValueError:
                return "not a number"
            return None
        if self.kind in ("bool", "choice"):
            return None
        if not self.spec.get("optional") and not str(self.value).strip():
            return "required"
        return None


# --------------------------------------------------------------------------
# screens


class Screen:
    title = ""

    def __init__(self, app: "App") -> None:
        self.app = app

    def on_key(self, ch: int) -> None:
        pass

    def draw(self, win) -> None:
        pass

    def back(self) -> None:
        self.app.pop()


class MainMenu(Screen):
    title = "mtool"

    def __init__(self, app: "App") -> None:
        super().__init__(app)
        self.items = list(COMMANDS.keys()) + ["quit"]
        self.sel = 0

    def on_key(self, ch: int) -> None:
        if ch in (curses.KEY_UP, ord("k")):
            self.sel = (self.sel - 1) % len(self.items)
        elif ch in (curses.KEY_DOWN, ord("j")):
            self.sel = (self.sel + 1) % len(self.items)
        elif ch in (curses.KEY_ENTER, 10, 13, curses.KEY_RIGHT, ord("l")):
            target = self.items[self.sel]
            if target == "quit":
                self.app.quit = True
            else:
                self.app.push(GroupMenu(self.app, target))
        elif ch in (ord("q"), 27):
            self.app.quit = True

    def draw(self, win) -> None:
        maxy, maxx = win.getmaxyx()
        y = 2
        draw(win, y, 2, "mtool", self.app.a_accent | curses.A_BOLD)
        draw(win, y, 9, f"v{__version__}  ·  five drawers, one wire", self.app.a_dim)
        y += 2
        for i, key in enumerate(self.items):
            if key == "quit":
                label, desc = "Quit", "leave the bench"
            else:
                meta = COMMANDS[key]
                label = meta["title"]
                desc = meta["blurb"]
            selected = i == self.sel
            marker = "» " if selected else "  "
            attr = self.app.a_sel if selected else 0
            draw(win, y, 2, marker + label.ljust(12), attr)
            draw(win, y, 17, desc, self.app.a_dim if not selected else attr)
            y += 1
        y += 1
        draw(win, y, 2, "↑↓ move    enter open    q quit", self.app.a_dim)


class GroupMenu(Screen):
    def __init__(self, app: "App", group: str) -> None:
        super().__init__(app)
        self.group = group
        self.meta = COMMANDS[group]
        self.items = self.meta["items"]
        self.sel = 0
        self.title = self.meta["title"]

    def on_key(self, ch: int) -> None:
        if ch in (curses.KEY_UP, ord("k")):
            self.sel = (self.sel - 1) % len(self.items)
        elif ch in (curses.KEY_DOWN, ord("j")):
            self.sel = (self.sel + 1) % len(self.items)
        elif ch in (curses.KEY_ENTER, 10, 13, curses.KEY_RIGHT, ord("l")):
            self.app.push(FormScreen(self.app, self.group, self.items[self.sel]))
        elif ch in (27, curses.KEY_LEFT, ord("h")):
            self.back()

    def draw(self, win) -> None:
        maxy, maxx = win.getmaxyx()
        y = 2
        draw(win, y, 2, self.meta["title"], self.app.a_accent | curses.A_BOLD)
        draw(win, y, 2 + len(self.meta["title"]) + 3, self.meta["blurb"], self.app.a_dim)
        y += 2
        for i, item in enumerate(self.items):
            selected = i == self.sel
            attr = self.app.a_sel if selected else 0
            marker = "» " if selected else "  "
            draw(win, y, 2, marker + item["name"].ljust(28), attr)
            draw(win, y, 32, item["desc"], self.app.a_dim if not selected else attr)
            y += 1
        y += 1
        draw(win, y, 2, "↑↓ move    enter configure    esc back", self.app.a_dim)


class GuildPicker(Screen):
    """Guild list returned by the token. Enter opens the nuke config."""

    def __init__(self, app: "App", guilds: list, who: str, token: str,
                 err: str = "", mode: str = "auto") -> None:
        super().__init__(app)
        self.guilds = guilds
        self.who = who
        self.token = token
        self.err = err
        self.mode = mode
        self.sel = 0
        self.offset = 0
        self.title = "choose a server"

    def on_key(self, ch: int) -> None:
        if not self.guilds:
            if ch in (27, ord("q")):
                self.back()
            return
        if ch in (curses.KEY_UP, ord("k")):
            self.sel = (self.sel - 1) % len(self.guilds)
        elif ch in (curses.KEY_DOWN, ord("j")):
            self.sel = (self.sel + 1) % len(self.guilds)
        elif ch in (curses.KEY_PPAGE,):
            self.sel = max(0, self.sel - 10)
        elif ch in (curses.KEY_NPAGE,):
            self.sel = min(len(self.guilds) - 1, self.sel + 10)
        elif ch in (curses.KEY_ENTER, 10, 13, curses.KEY_RIGHT, ord("l")):
            self.app.push(FormScreen(self.app, "discord", self._item(self.guilds[self.sel])))
        elif ch in (27, curses.KEY_LEFT, ord("h")):
            self.back()

    def _item(self, g) -> dict:
        base = next(i for i in COMMANDS["discord"]["items"] if i.get("cmd") == "nuke"
                    and not i.get("flow"))
        fields = []
        for spec in base["fields"]:
            s = dict(spec)
            if s["name"] == "guild":
                s["default"] = g.id
                s["volatile"] = True
            if s["name"] == "token":
                s["default"] = self.token
                s["volatile"] = True
            if s["name"] == "mode":
                s["default"] = self.mode
                s["volatile"] = True
            if s["name"] == "rename":
                s["default"] = "nuked"
                s["optional"] = False
            fields.append(s)
        return {
            "name": f"Nuke {g.name}"[:38],
            "cmd": "nuke",
            "desc": f"{g.id}  ·  {g.badge()}",
            "fields": fields,
        }

    def draw(self, win) -> None:
        maxy, maxx = win.getmaxyx()
        y = 2
        draw(win, y, 2, "choose a server", self.app.a_accent | curses.A_BOLD)
        draw(win, y, 19, f"{self.who}  ·  {len(self.guilds)} reachable", self.app.a_dim)
        y += 2
        if not self.guilds:
            if self.err:
                draw(win, y, 2, "token rejected by discord", self.app.a_err | curses.A_BOLD)
                y += 1
                for chunk in wrap(self.err, max(20, maxx - 6))[:6]:
                    draw(win, y, 2, chunk, self.app.a_val)
                    y += 1
                y += 1
                draw(win, y, 2, "diagnose:  python -m mtool discord doctor --token ...",
                     self.app.a_warn)
                y += 1
                draw(win, y, 2, 'a bot token needs the "Bot " prefix — mtool now retries '
                                "automatically", self.app.a_dim)
            else:
                draw(win, y, 2, f"{self.who} authenticated, but this account holds "
                                "admin on no guild", self.app.a_err)
                draw(win, y + 2, 2, "check the account, or the token belongs to a "
                                    "different user", self.app.a_dim)
            draw(win, maxy - 2, 2, "esc back", self.app.a_dim)
            return

        rows = maxy - y - 4
        if self.sel < self.offset:
            self.offset = self.sel
        if self.sel >= self.offset + rows:
            self.offset = self.sel - rows + 1

        for i in range(self.offset, min(len(self.guilds), self.offset + rows)):
            g = self.guilds[i]
            selected = i == self.sel
            attr = self.app.a_sel if selected else 0
            marker = "» " if selected else "  "
            badge = g.badge()
            draw(win, y, 2, marker + g.name[:38].ljust(40), attr)
            draw(win, y, 46, g.id.ljust(20), attr if selected else self.app.a_dim)
            battr = self.app.a_warn if (g.owner or g.admin) else self.app.a_dim
            draw(win, y, 68, badge, battr if not selected else attr)
            y += 1

        draw(win, maxy - 2, 2, "↑↓ move    enter configure    esc back", self.app.a_dim)


class FormScreen(Screen):
    def __init__(self, app: "App", group: str, item: dict) -> None:
        super().__init__(app)
        self.group = group
        self.item = item
        self.fields = [Field.build(s) for s in item["fields"]]
        self._load_saved()
        self.idx = 0  # 0..n-1 fields, n == run button
        self.offset = 0
        self.title = item["name"]

    # --- persistence ---
    def _store_key(self) -> str:
        return self.item.get("store") or self.item["cmd"]

    def _load_saved(self) -> None:
        saved = store.form_values(self.group, self._store_key())
        if not saved:
            return
        for fd in self.fields:
            if fd.spec.get("volatile"):
                continue
            name = fd.spec["name"]
            if name not in saved:
                continue
            v = saved[name]
            try:
                if fd.kind == "bool":
                    fd.value = bool(v)
                elif fd.kind == "int":
                    fd.value = str(int(v))
                elif fd.kind == "float":
                    fd.value = str(float(v))
                elif fd.kind == "choice":
                    if v in fd.spec["choices"]:
                        fd.value = v
                else:
                    fd.value = "" if v is None else str(v)
            except (TypeError, ValueError):
                continue

    # --- navigation ---
    @property
    def on_button(self) -> bool:
        return self.idx >= len(self.fields)

    def on_key(self, ch: int) -> None:
        n = len(self.fields)
        if ch in (curses.KEY_UP,):
            self.idx = (self.idx - 1) % (n + 1)
        elif ch in (curses.KEY_DOWN, 9):  # down / tab
            self.idx = (self.idx + 1) % (n + 1)
        elif ch == curses.KEY_BTAB:
            self.idx = (self.idx - 1) % (n + 1)
        elif ch in (27, curses.KEY_LEFT) and not self.on_button:
            if self.fields[self.idx].kind == "choice":
                self.fields[self.idx].cycle(-1)
            elif self.fields[self.idx].kind == "bool":
                self.fields[self.idx].cycle(1)
            else:
                self.back()
        elif ch == 27:
            self.back()
        elif ch == curses.KEY_RIGHT and not self.on_button:
            self.fields[self.idx].cycle(1)
        elif ch in (curses.KEY_ENTER, 10, 13):
            if self.on_button:
                self.submit()
            else:
                field = self.fields[self.idx]
                if field.kind in ("bool", "choice"):
                    field.cycle(1)
                else:
                    self.idx = (self.idx + 1) % (n + 1)
        elif ch in (curses.KEY_BACKSPACE, 8, 127):
            if not self.on_button:
                self.fields[self.idx].backspace()
        elif ch == ord(" ") and not self.on_button and self.fields[self.idx].kind == "bool":
            self.fields[self.idx].cycle(1)
        else:
            if not self.on_button:
                self.fields[self.idx].type_char(ch)

    def submit(self) -> None:
        bad = False
        for field in self.fields:
            field.error = field.validate() or ""
            if field.error:
                bad = True
        if bad:
            self.idx = next(i for i, fd in enumerate(self.fields) if fd.error)
            return
        ns = SimpleNamespace(**{fd.spec["name"]: fd.coerce() for fd in self.fields})
        values = {fd.spec["name"]: fd.coerce() for fd in self.fields}
        store.save_form(self.group, self._store_key(), values)
        if self.item.get("flow") == "guilds":
            # the picker configures the same nuke form, so everything it
            # carries over has to land there too — token, token type, and the
            # spam/rename/role settings. Only the fields the picker owns
            # (guild id, the token it just typed) stay out of that copy.
            merged = store.form_values(self.group, "nuke")
            for fd in self.fields:
                if fd.spec.get("volatile"):
                    continue
                merged[fd.spec["name"]] = fd.coerce()
            store.save_form(self.group, "nuke", merged)
        if self.item.get("flow") == "guilds":
            token = str(ns.token or "").strip()
            if not token:
                return
            self.app.pick_guilds(token, str(getattr(ns, "mode", "auto") or "auto"))
            return
        self.app.start_task(self.group, self.item["cmd"], ns, self.item["name"])

    # --- render ---
    def draw(self, win) -> None:
        maxy, maxx = win.getmaxyx()
        y = 2
        draw(win, y, 2, self.item["name"], self.app.a_accent | curses.A_BOLD)
        draw(win, y, 2 + len(self.item["name"]) + 3, self.item["desc"], self.app.a_dim)
        y += 2
        rows = maxy - y - 4
        if self.idx < self.offset:
            self.offset = self.idx
        if self.idx >= self.offset + rows - 1:
            self.offset = max(0, self.idx - rows + 2)

        for i in range(self.offset, min(len(self.fields), self.offset + rows)):
            field = self.fields[i]
            selected = i == self.idx
            attr = self.app.a_sel if selected else 0
            draw(win, y, 2, "  " + field.label.ljust(24), attr)

            area = max(0, maxx - 30)
            if field.value or field.kind in ("bool", "choice"):
                cell = field.display()
                if selected and field.kind in ("text", "int", "float", "secret"):
                    cell += "▏"
                cell_attr = attr if selected else self.app.a_val
            else:
                cell = field.hint
                cell_attr = self.app.a_dim
            # pad to the full cell width so shorter values clear longer ones
            draw(win, y, 28, cell[:area].ljust(area), cell_attr)

            if field.error:
                draw(win, y, maxx - len(field.error) - 3, field.error, self.app.a_err)
            y += 1

        # run button
        button = "  [ Run ]  "
        attr = (self.app.a_sel if self.on_button else self.app.a_dim) | curses.A_BOLD
        draw(win, y + 1, 2, button, attr)
        draw(win, y + 1, 14, "enter to start    esc to go back", self.app.a_dim)

        draw(win, maxy - 2, 2, "↑↓ field    ←→ cycle    tab next    enter run    esc back",
             self.app.a_dim)


class OutputScreen(Screen):
    def __init__(self, app: "App", title: str) -> None:
        super().__init__(app)
        self.title = title
        self.scroll = 0  # 0 = follow tail
        self.t0 = time.monotonic()

    def on_key(self, ch: int) -> None:
        lines = len(self.app.lines)
        if ch in (curses.KEY_UP, ord("k")):
            self.scroll += 1
        elif ch in (curses.KEY_DOWN, ord("j")):
            self.scroll = max(0, self.scroll - 1)
        elif ch == curses.KEY_PPAGE:
            self.scroll += 15
        elif ch == curses.KEY_NPAGE:
            self.scroll = max(0, self.scroll - 15)
        elif ch == curses.KEY_HOME:
            self.scroll = max(0, lines - 1)
        elif ch == curses.KEY_END:
            self.scroll = 0
        elif ch == 24:  # ctrl-x
            net.STOP.set()
            self.app.lines.append("[tui] cancel requested — workers stop at the next check")
        elif ch == 27:
            self.back()

    def draw(self, win) -> None:
        maxy, maxx = win.getmaxyx()
        lines = list(self.app.lines)
        rows = maxy - 4
        end = max(0, len(lines) - self.scroll)
        start = max(0, end - rows)
        y = 2
        for line in lines[start:end]:
            draw(win, y, 2, line, self.app.a_val)
            y += 1
            if y >= 2 + rows:
                break

        status = "running" if self.app.running else "done"
        elapsed = time.monotonic() - self.t0
        spin = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"[int(elapsed * 12) % 10] if self.app.running else "·"
        draw(win, 1, 2, f"{spin} {status}  {elapsed:0.1f}s  {len(lines)} lines", self.app.a_dim)
        if self.scroll:
            draw(win, maxy - 2, maxx - 22, f"scrolled {self.scroll} ", self.app.a_warn)
        draw(win, maxy - 2, 2, "esc back    ↑↓ scroll    ctrl-x cancel", self.app.a_dim)


# --------------------------------------------------------------------------
# app


def wrap(text: str, width: int) -> list[str]:
    words, lines, cur = str(text).split(), [], ""
    for w in words:
        if not cur:
            cur = w
        elif len(cur) + 1 + len(w) <= width:
            cur += " " + w
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines or [""]


def draw(win, y: int, x: int, text: str, attr: int = 0) -> None:
    maxy, maxx = win.getmaxyx()
    if y < 0 or y >= maxy or x >= maxx:
        return
    text = str(text)[: max(0, maxx - x - 1)]
    try:
        win.addstr(y, x, text, attr)
    except curses.error:
        pass


class App:
    def __init__(self, scr) -> None:
        self.scr = scr
        self.stack: list[Screen] = []
        self.q: queue.SimpleQueue = queue.SimpleQueue()
        self.lines: list[str] = []
        self.running = False
        self.quit = False
        self._thread: threading.Thread | None = None
        self._on_done = None
        self._fetched = None
        self._token = ""
        self._mode = "auto"
        self.a_sel = 0
        self.a_dim = 0
        self.a_accent = 0
        self.a_val = 0
        self.a_err = 0
        self.a_warn = 0
        self.push(MainMenu(self))

    # --- stack ---
    def push(self, screen: Screen) -> None:
        self.stack.append(screen)

    def pop(self) -> None:
        if len(self.stack) > 1:
            self.stack.pop()

    # --- task ---
    def start_task(self, group: str, cmd: str, ns: SimpleNamespace, title: str) -> None:
        net.STOP.clear()
        self.lines = []
        self.running = True
        self.push(OutputScreen(self, title))

        def worker() -> None:
            old = sys.stdout
            writer = _QueueWriter(self.q)
            sys.stdout = writer
            try:
                HANDLERS[group](cmd, ns)
            except SystemExit:
                pass
            except BaseException as exc:  # surface anything to the pane
                self.q.put(f"[tui] {type(exc).__name__}: {exc}")
            finally:
                writer.flush()
                sys.stdout = old
                self.q.put(DONE)

        self._thread = threading.Thread(target=worker, daemon=True)
        self._thread.start()

    def pick_guilds(self, token: str, mode: str = "auto") -> None:
        """Fetch the token's admin/manage guilds, then swap in the picker."""
        net.STOP.clear()
        self.lines = []
        self.running = True
        self._fetched = None
        self._token = token
        self._mode = mode
        self.push(OutputScreen(self, "fetching guilds"))
        self._on_done = self._show_picker

        def worker() -> None:
            old = sys.stdout
            writer = _QueueWriter(self.q)
            sys.stdout = writer
            try:
                self._fetched = discord.fetch_guilds(token, mode=mode)
            except SystemExit:
                pass
            except BaseException as exc:
                self._fetched = ([], "", f"{type(exc).__name__}: {exc}")
            finally:
                writer.flush()
                sys.stdout = old
                self.q.put(DONE)

        self._thread = threading.Thread(target=worker, daemon=True)
        self._thread.start()

    def _show_picker(self) -> None:
        guilds, who, err = self._fetched if self._fetched else ([], "?", "")
        self.pop()  # drop the loader
        self.push(GuildPicker(self, guilds, who, self._token, err, self._mode))

    def drain(self) -> None:
        while True:
            try:
                msg = self.q.get_nowait()
            except queue.Empty:
                return
            if msg is DONE:
                self.running = False
                cb, self._on_done = self._on_done, None
                if cb is not None:
                    cb()
            else:
                self.lines.append(msg)
                if len(self.lines) > 20000:
                    del self.lines[:5000]

    # --- render ---
    def chrome(self) -> None:
        maxy, maxx = self.scr.getmaxyx()
        title = self.stack[-1].title if self.stack else ""
        bar = f" mtool {__version__} "
        draw(self.scr, 0, 0, bar + " " * max(0, maxx - len(bar) - 1), curses.A_REVERSE)
        draw(self.scr, 0, maxx - len(title) - 2, f" {title} ", curses.A_REVERSE | curses.A_BOLD)
        if self.running:
            label = " TASK RUNNING "
            draw(self.scr, 1, maxx - len(label) - 2, label, self.a_warn | curses.A_BOLD)

    def loop(self) -> None:
        curses.curs_set(0)
        try:
            curses.start_color()
            curses.use_default_colors()
            self.a_sel = curses.color_pair(1) | curses.A_BOLD
            self.a_dim = curses.color_pair(2)
            self.a_accent = curses.color_pair(3) | curses.A_BOLD
            self.a_err = curses.color_pair(4) | curses.A_BOLD
            self.a_warn = curses.color_pair(5) | curses.A_BOLD
            self.a_val = 0
        except curses.error:
            pass

        self.scr.keypad(False)
        self.scr.timeout(KEY_TIMEOUT)

        while not self.quit:
            self.drain()
            self.scr.erase()
            self.chrome()
            if self.stack:
                try:
                    self.stack[-1].draw(self.scr)
                except Exception:
                    pass
            self.scr.refresh()
            ch = read_key(self.scr)
            if ch == -1:
                continue
            if ch == 3:  # ctrl-c
                self.quit = True
                break
            try:
                self.stack[-1].on_key(ch)
            except Exception:
                pass


def run_tui() -> int:
    import locale

    locale.setlocale(locale.LC_ALL, "")

    def boot(scr) -> None:
        curses.raw()
        curses.def_prog_mode()
        curses.start_color()
        try:
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_CYAN, -1)     # selection
            curses.init_pair(2, curses.COLOR_BLUE, -1)     # dim
            curses.init_pair(3, curses.COLOR_GREEN, -1)    # accent
            curses.init_pair(4, curses.COLOR_RED, -1)      # error
            curses.init_pair(5, curses.COLOR_YELLOW, -1)   # warning
        except curses.error:
            pass
        curses.curs_set(0)
        App(scr).loop()

    curses.wrapper(boot)
    net.STOP.set()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_tui())
