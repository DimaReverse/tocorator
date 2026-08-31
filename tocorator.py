#!/usr/bin/env python3
"""
████████╗ ██████╗  ██████╗ ██████╗ ██████╗  █████╗ ████████╗ ██████╗ ██████╗
TOCORATOR — fancy TUI for the Nuitka onefile payload extractor (by dimareverse)
Fully static: the target binary is NEVER executed.
"""

from __future__ import annotations

import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nuitka_onefile_extractor as core  # noqa: E402

FAST = os.environ.get("TOCORATOR_FAST") == "1"
APP = "TOCORATOR"
AUTHOR = "dimareverse"
TAGLINE = "Nuitka Onefile TOC Extractor :: fully static :: never runs the target"

# ---------------------------------------------------------------- colors ----
def _ansi_ok():
    if os.environ.get("NO_COLOR"):
        return False
    if os.name == "nt":
        os.system("")  # enable VT processing on conhost
    return sys.stdout.isatty() or os.name == "nt"


ANSI = _ansi_ok()


def c(code: str, s: str) -> str:
    return "\x1b[%sm%s\x1b[0m" % (code, s) if ANSI else str(s)


def fg256(n: int, s: str) -> str:
    return "\x1b[38;5;%dm%s\x1b[0m" % (n, s) if ANSI else str(s)


BOLD = "1"
DIM = "2"
RED = "31"
GREEN = "32"
YELLOW = "33"
BLUE = "34"
MAGENTA = "35"
CYAN = "36"
WHITE = "37"
GREY = "90"

# ---------------------------------------------------------------- banner ----
BANNER = r"""
████████╗ ██████╗  ██████╗ ██████╗ ██████╗  █████╗ ████████╗ ██████╗ ██████╗
╚══██╔══╝██╔═══██╗██╔════╝██╔═══██╗██╔══██╗██╔══██╗╚══██╔══╝██╔═══██╗██╔══██╗
   ██║   ██║   ██║██║     ██║   ██║██████╔╝███████║   ██║   ██║   ██║██████╔╝
   ██║   ██║   ██║██║     ██║   ██║██╔══██╗██╔══██║   ██║   ██║   ██║██╔══██╗
   ██║   ╚██████╔╝╚██████╗╚██████╔╝██║  ██║██║  ██║   ██║   ╚██████╔╝██║  ██║
   ╚═╝    ╚═════╝  ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝
""".strip("\n").split("\n")

# cyan -> magenta -> pink gradient
GRADIENT = [45, 44, 43, 49, 48, 49, 99, 135, 171, 207, 213, 218, 219]


def banner():
    for i, line in enumerate(BANNER):
        print(fg256(GRADIENT[i % len(GRADIENT)], "  " + line))
    print(c(BOLD, c(MAGENTA, "           by %s" % AUTHOR)))
    print(c(DIM, c(CYAN, "           " + TAGLINE)))
    print()


def title():
    if ANSI:
        sys.stdout.write("\x1b]0;%s ~ by %s\x07" % (APP, AUTHOR))


def clear():
    if ANSI:
        sys.stdout.write("\x1b[2J\x1b[H")


# ------------------------------------------------------------- utilities ----
def hr(ch="─", col=GREY):
    print(c(col, ch * 78))


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def vlen(s: str) -> int:
    return len(ANSI_RE.sub("", s))


def box(lines, col=CYAN, title_str=None, pad=2):
    width = max([vlen(l) for l in lines] + [vlen(title_str or "") + 2]) + pad * 2
    print(c(col, "╔" + "═" * width + "╗"))
    if title_str:
        print(c(col, "║ ") + c(BOLD, title_str) + " " * (width - vlen(title_str) - 2) + c(col, " ║"))
    for l in lines:
        print(c(col, "║ ") + l + " " * (width - vlen(l) - 2) + c(col, " ║"))
    print(c(col, "╚" + "═" * width + "╝"))


def ok(msg):
    print(c(BOLD, c(GREEN, "  [OK] ")) + msg)


def warn(msg):
    print(c(BOLD, c(YELLOW, "  [!!] ")) + msg)


def err(msg):
    print(c(BOLD, c(RED, "  [XX] ")) + msg)


def ask(prompt, default=""):
    try:
        raw = input(c(BOLD, c(CYAN, "  ? " + prompt)) + (" [%s]" % default if default != "" else "") + c(GREY, ": "))
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    raw = raw.strip()
    return raw if raw else default


def spin(label, fn):
    """Run fn() with a braille spinner; returns (result, seconds)."""
    if not ANSI or FAST:
        t0 = time.time()
        print(c(GREY, "  ... " + label))
        return fn(), time.time() - t0
    frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    result, error, t0, i = None, None, time.time(), 0
    import threading

    done = threading.Event()

    def run():
        nonlocal result, error
        try:
            result = fn()
        except BaseException as e:  # re-raised on the main thread below
            error = e
        finally:
            done.set()

    th = threading.Thread(target=run, daemon=True)
    th.start()
    while not done.wait(0.06):
        i += 1
        f = frames[i % len(frames)]
        dt = time.time() - t0
        sys.stdout.write(
            "\r  " + fg256(45, f) + " " + c(CYAN, label) + c(GREY, "  (%.1fs)" % dt) + "\x1b[K"
        )
        sys.stdout.flush()
    th.join()
    sys.stdout.write("\r\x1b[K")
    sys.stdout.flush()
    if error is not None:
        raise error
    return result, time.time() - t0


def progress(cur, total, label=""):
    if not ANSI:
        return
    width = 34
    frac = 0 if not total else cur / total
    filled = int(frac * width)
    bar = "█" * filled + "·" * (width - filled)
    pct = frac * 100
    sys.stdout.write(
        "\r  " + fg256(45, bar) + " " + c(BOLD, "%5.1f%%" % pct) + c(GREY, " %d/%d " % (cur, total)) + c(MAGENTA, label[:34]) + "\x1b[K"
    )
    sys.stdout.flush()


# ------------------------------------------------------------ hexdump -------
def hexdump(data, base=0, col=CYAN):
    for i in range(0, min(len(data), 256), 16):
        chunk = data[i : i + 16]
        hexs = " ".join("%02x" % b for b in chunk)
        hexs = hexs.ljust(47)
        asc = "".join(chr(b) if 32 <= b < 127 else "·" for b in chunk)
        print("  " + c(col, "%08x  " % (base + i)) + c(GREY, hexs) + "  " + c(WHITE, asc))


def zlib_crc(b):
    import zlib

    return zlib.crc32(b)


# ------------------------------------------------------------ app state -----
class App:
    def __init__(self):
        self.target = None
        self.buf = None
        self.region = None
        self.header_off = None
        self.where = None
        self.info = None

    # -------------------------------------------------- target loading ----
    def load_target(self, path=None):
        if path is None:
            clear()
            banner()
        while True:
            if path:
                t = path
                path = None
            else:
                t = ask("path to the Nuitka onefile binary (or drag & drop it here)")
                if t is None:
                    return False
                t = t.strip().strip('"').strip("'")
            if not t:
                continue
            t = os.path.expandvars(os.path.expanduser(t))
            if not os.path.isfile(t):
                err("file not found: " + t)
                continue
            self.target = t
            break

        def parse():
            with open(self.target, "rb") as f:
                self.buf = f.read()
            found = core.discover(self.buf)
            if not found:
                raise ValueError("no Nuitka onefile payload found (wrong target?)")
            region, off, where = found
            info = core.parse_region(region, verify=True)
            info.offset = off
            info.location = where
            info.length = 3 + info.body_len
            self.region, self.header_off, self.where, self.info = region, off, where, info
            return info

        try:
            info, dt = spin("rebuilding the TOC from %s" % os.path.basename(self.target), parse)
        except Exception as e:
            err("Nuitka payload not found/unreadable: %s" % e)
            if self.buf:
                box(
                    [c(WHITE, core.identify_container(self.buf))],
                    col=RED,
                    title_str="THIS FILE IS NOT A NUITKA ONEFILE",
                )
                print(c(GREY, "  supported locations: RCDATA #27 resource, PE overlay,"))
                print(c(GREY, "  EOF u64 trailer, or a KAX/KAY header embedded in a section."))
            self.target = None
            again = ask("try another file? (y/n)", "y")
            if again and again.lower().startswith("y"):
                return self.load_target()
            return False
        ok("payload analyzed in %.2fs — %d TOC entries" % (dt, len(info.entries)))
        time.sleep(0.4 if not FAST else 0)
        return True

    # ------------------------------------------------------- panels -------
    def panel_info(self):
        info = self.info
        total_u = sum(e.size for e in info.entries)
        by_ext = {}
        for e in info.entries:
            ext = os.path.splitext(e.name)[1].lower() or "(no ext)"
            by_ext[ext] = by_ext.get(ext, 0) + 1
        top_ext = sorted(by_ext.items(), key=lambda kv: -kv[1])[:8]
        pv = core.detect_python_version(info.entries)

        lines = [
            c(BOLD, os.path.abspath(self.target)),
            "",
            "  file size     : " + c(WHITE, core.human(len(self.buf))),
            "  payload       : " + c(WHITE, "%s" % info.location),
            "  header offset : " + c(WHITE, "%d  (%s)" % (info.offset, core.human(info.length))),
            "  compression   : " + c(WHITE, ("zstd " + ("[archive: per-file frames]" if info.archive else "[single stream]")) if info.compressed == "Y" else "none (stored)"),
            "  TOC names     : " + c(WHITE, info.name_encoding) + c(GREY, "  |  crc32: ") + (c(GREEN, "present") if info.has_checksums else c(GREY, "absent")),
            "  entries       : " + c(BOLD, c(MAGENTA, str(len(info.entries)))) + c(GREY, "  |  uncompressed: ") + c(WHITE, core.human(total_u)),
        ]
        if pv:
            lines.append("  embedded py   : " + c(BOLD, c(YELLOW, "CPython " + pv)))
        lines.append("")
        lines.append(c(GREY, "  top extensions: ") + ", ".join("%s×%d" % (k, v) for k, v in top_ext))
        top = sorted(info.entries, key=lambda e: -e.size)[:5]
        lines.append(c(GREY, "  top 5 files   :"))
        for e in top:
            lines.append("      " + c(WHITE, core.human(e.size).rjust(10)) + "  " + c(CYAN, e.name))
        box(lines, col=45, title_str="PAYLOAD ANALYSIS")

    def panel_list(self):
        info = self.info
        flt = ask("name filter (enter = all)", "")
        if flt is None:
            return
        flt_l = flt.lower()
        rows = [e for e in info.entries if flt_l in e.name.lower()]
        rows.sort(key=lambda e: -e.size)
        if not rows:
            warn("no entries for filter '%s'" % flt)
            return
        print()
        print("  " + c(GREY, "%4s  %10s  %s" % ("#", "size", "name")))
        hr()
        page = 0
        per = 28
        for i, e in enumerate(rows):
            if page and i % per == 0:
                try:
                    if input(c(GREY, "  -- enter to continue (q to go back) --")).strip().lower().startswith("q"):
                        break
                except (EOFError, KeyboardInterrupt):
                    break
                page += 1
            ext = os.path.splitext(e.name)[1].lower()
            ecol = {".exe": GREEN, ".dll": YELLOW, ".pyd": MAGENTA}.get(ext, CYAN)
            print(
                "  "
                + c(GREY, "%4d" % i)
                + "  "
                + c(WHITE, core.human(e.size).rjust(10))
                + "  "
                + c(ecol, e.name)
            )
        print()
        ok("%d entries shown" % len(rows))

    def panel_extract(self):
        info = self.info
        default_out = os.path.splitext(self.target)[0] + ".extracted"
        outdir = ask("output directory", default_out)
        if outdir is None:
            return
        t0 = time.time()
        os.makedirs(outdir, exist_ok=True)
        written, failures, total_bytes = 0, [], 0
        entries = sorted(info.entries, key=lambda e: -e.size)
        print()
        for i, e in enumerate(entries, 1):
            try:
                rel = core.safe_relpath(e.name)
                data = core.entry_data(info, e)
                if e.crc32 is not None and (zlib_crc(data) or 1) != e.crc32:
                    failures.append((e.name, "crc32 mismatch"))
                dest = os.path.join(outdir, rel)
                d = os.path.dirname(dest)
                if d:
                    os.makedirs(d, exist_ok=True)
                with open(dest, "wb") as f:
                    f.write(data)
                written += 1
                total_bytes += len(data)
            except Exception as ex:
                failures.append((e.name, str(ex)))
            if i % 7 == 0 or i == len(entries):
                progress(i, len(entries), e.name)
        progress(len(entries), len(entries), "done!")
        print("\n")
        lines = [
            "  files extracted: " + c(BOLD, c(GREEN, "%d/%d" % (written, len(info.entries)))),
            "  bytes written  : " + c(WHITE, core.human(total_bytes)),
            "  destination    : " + c(BOLD, c(CYAN, os.path.abspath(outdir))),
            "  elapsed        : " + c(GREY, "%.2fs" % (time.time() - t0)),
        ]
        if info.has_checksums:
            crc_fail = len([f for f in failures if f[1] == "crc32 mismatch"])
            lines.insert(2, "  crc32 verified : " + c(GREEN, str(len(info.entries) - crc_fail)) + c(GREY, "/" + str(len(info.entries))))
        try:
            mpath = core.write_manifest(outdir, info)
            lines.append("  manifest       : " + c(GREY, os.path.basename(mpath)))
        except Exception:
            pass
        first = info.entries[0] if info.entries else None
        if first is not None and first.name.lower().endswith(".dll") and not any(
            e.name.lower().endswith(".exe") for e in info.entries
        ):
            try:
                core.write_dll_launcher(outdir, first.name)
                lines.append("")
                lines.append(c(BOLD, c(YELLOW, "  >> DLL-mode dist: no .exe inside the payload (that's normal!).")))
                lines.append("     Run it with: " + c(BOLD, c(CYAN, "python RUN_APP.pyw")) + c(GREY, "  (inside the folder)"))
            except Exception:
                pass
        if failures:
            lines.append("")
            lines.append(c(BOLD, c(RED, "  errors: %d" % len(failures))))
            for name, why in failures[:8]:
                lines.append("    " + c(RED, "• " + name) + c(GREY, " — " + why))
        box(lines, col=GREEN if not failures else YELLOW, title_str="EXTRACTION COMPLETE")

    def panel_inspect(self):
        info = self.info
        q = ask("entry name (or list number)", "")
        if q is None or not q:
            return
        e = None
        if q.isdigit():
            rows = sorted(info.entries, key=lambda x: -x.size)
            idx = int(q)
            if 0 <= idx < len(rows):
                e = rows[idx]
        if e is None:
            hits = [x for x in info.entries if q.lower() in x.name.lower()]
            if not hits:
                warn("entry not found")
                return
            if len(hits) > 1:
                for i, h in enumerate(hits[:15]):
                    print("   %s %s" % (c(GREY, "[%d]" % i), c(CYAN, h.name)))
                j = ask("which one? (number)", "0")
                if j is None or not j.isdigit() or int(j) >= len(hits[:15]):
                    return
                e = hits[int(j)]
            else:
                e = hits[0]
        try:
            data = core.entry_data(info, e)
        except Exception as ex:
            err(str(ex))
            return
        print()
        print("  " + c(BOLD, e.name) + c(GREY, "  — %s  (payload offset %d)" % (core.human(e.size), e.data_offset)))
        hexdump(data[:256])
        if data[:2] == b"MZ":
            ok("PE/Windows image")
        elif data[:4] == b"\x7fELF":
            ok("ELF/Linux image")
        else:
            warn("unrecognized format (generic data)")

    def panel_dump(self):
        default = os.path.splitext(self.target)[0] + ".payload.bin"
        out = ask("destination file", default)
        if out is None:
            return
        with open(out, "wb") as f:
            f.write(self.region[: self.info.length])
        ok("payload region (%s) written to %s" % (core.human(self.info.length), os.path.abspath(out)))

    # --------------------------------------------------------- mainloop ---
    def menu(self):
        base = os.path.basename(self.target)
        n = len(self.info.entries)
        print()
        print(c(GREY, "  ┌─ target: ") + c(BOLD, c(WHITE, base)) + c(GREY, "   TOC entries: ") + c(BOLD, c(MAGENTA, str(n))))
        print()
        items = [
            ("1", "Analyze payload", CYAN),
            ("2", "List TOC (with filter)", MAGENTA),
            ("3", "Extract payload", GREEN),
            ("4", "Inspect entry (hexdump)", YELLOW),
            ("5", "Dump raw payload", BLUE),
            ("6", "Change target", GREY),
            ("0", "Quit", RED),
        ]
        for k, label, col in items:
            print("     " + c(BOLD, c(col, "[%s]" % k)) + "  " + label)
        print()
        print(c(GREY, "  └─ %s by %s" % (APP, AUTHOR)))
        return ask("choice", "1")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    title()
    clear()
    banner()
    if core.zstd is None:
        warn("missing module 'zstandard' → compressed payloads unreadable. Fix: pip install zstandard")
    if core.pefile is None:
        warn("missing 'pefile' → some payload sources (resource #27) undetected. Fix: pip install pefile")
    print()

    app = App()
    target = None
    for a in argv:
        if not a.startswith("-"):
            target = a
    if target and not app.load_target(target):
        return 1
    while not app.target:
        if not app.load_target():
            print()
            err("no target loaded — see you next time!")
            return 1

    actions = {
        "1": app.panel_info,
        "2": app.panel_list,
        "3": app.panel_extract,
        "4": app.panel_inspect,
        "5": app.panel_dump,
    }
    while True:
        choice = app.menu()
        if choice is None or choice == "0":
            break
        act = actions.get(choice)
        if act is None:
            if choice == "6":
                if not app.load_target():
                    break
                continue
            warn("invalid choice")
            continue
        print()
        hr()
        try:
            act()
        except KeyboardInterrupt:
            print()
            warn("interrupted")
        except Exception as e:  # keep the TUI alive
            err("%s: %s" % (type(e).__name__, e))
        print()
        try:
            input(c(GREY, "  -- enter to go back to the menu --"))
        except (EOFError, KeyboardInterrupt):
            break
        clear()
        banner()

    print()
    print(c(BOLD, c(MAGENTA, "  ✓ %s — by %s — bye & happy reversing!" % (APP, AUTHOR))))
    print()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        print(c(MAGENTA, "  ✓ TOCORATOR — by dimareverse — ciao!"))
        sys.exit(130)
