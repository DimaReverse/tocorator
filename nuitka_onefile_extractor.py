#!/usr/bin/env python3
"""Static extractor for Nuitka onefile payloads.

Parses the embedded payload of a Nuitka onefile binary *without ever
executing the target*. Supported payload locations:

  1. PE resource RCDATA #27            (Nuitka >= 2.6 / Commercial 4.x on Windows)
  2. PE overlay                        (classic appended payload)
  3. file trailer (u64 size at EOF)    (classic ELF style)
  4. raw scan for the 'KA[XY]' header  (payload merged into a section)

Supported payload formats (header "KA" + flag byte):
  'Y' zstd compressed, 'X' stored. Entries are one of:
      name\\0  (utf-16le on PE targets / utf-8 elsewhere)
      [flags byte, non-Windows builds only]
      u64 size (uncompressed)
      [u32 crc32, only when the build stored file checksums (cached tempdir)]
      [u32 compressed size, only in --onefile-as-archive + compressed builds]
      data  (raw, or an independent zstd frame in archive+compressed builds)
  terminated by an empty name.

Usage:
  python nuitka_onefile_extractor.py TARGET.exe [-o OUTDIR]
      [--list] [--info] [--no-verify] [--scan] [--dump-payload FILE]
"""

from __future__ import annotations

import argparse
import os
import re
import struct
import sys
import zlib

try:
    import pefile
except ImportError:
    pefile = None

try:
    import zstandard as zstd
except ImportError:
    zstd = None

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


class Entry:
    __slots__ = ("name", "size", "crc32", "compressed_size", "data_offset")

    def __init__(self, name, size, crc32, compressed_size, data_offset):
        self.name = name
        self.size = size
        self.crc32 = crc32
        self.compressed_size = compressed_size
        self.data_offset = data_offset  # offset of entry data within `plain`


class PayloadInfo:
    def __init__(self):
        self.location = None
        self.offset = None        # absolute file offset of the "KAX/KAY" header
        self.length = None        # payload region size in the file (3 + body bytes)
        self.compressed = None    # 'X' or 'Y'
        self.archive = False      # per-file zstd frames (--onefile-as-archive)
        self.has_checksums = False
        self.name_encoding = None
        self.entries: list[Entry] = []
        self.plain = None         # single-stream mode: decompressed TOC+data
        self.body_len = 0         # compressed body bytes consumed in the file


def human(n):
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0


def decompress_all_frames(data):
    """Decompress every zstd frame found in `data` (multi-threaded compression
    can emit several concatenated frames). Returns (plain, bytes_consumed).
    Non-frame trailing bytes (padding, u64 trailer) are ignored."""
    if zstd is None:
        raise RuntimeError(
            "module 'zstandard' required for compressed payloads (pip install zstandard)"
        )
    dctx = zstd.ZstdDecompressor()
    out = bytearray()
    remaining = data
    consumed = 0
    for _ in range(4096):  # safety bound
        if remaining[:4] != ZSTD_MAGIC:
            break  # padding / trailer / end of payload
        obj = dctx.decompressobj()
        out += obj.decompress(remaining)
        if not obj.eof:
            raise ValueError("truncated zstd frame")
        used = len(remaining) - len(obj.unused_data)
        consumed += used
        remaining = obj.unused_data
    return bytes(out), consumed


def decompress_frame(data, expected_size=None):
    plain, _consumed = decompress_all_frames(data)
    if expected_size is not None and len(plain) != expected_size:
        raise ValueError("decompressed %d bytes, expected %d" % (len(plain), expected_size))
    return plain


# --------------------------------------------------------------------------
# payload discovery
# --------------------------------------------------------------------------

def get_rcdata_27(buf):
    """Return (data, file_offset, description) of resource RCDATA #27, or None."""
    if pefile is None or buf[:2] != b"MZ":
        return None
    try:
        pe = pefile.PE(data=buf, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
        )
        if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            return None
        for rt in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if rt.struct.Id != 10:  # RT_RCDATA
                continue
            for rid in rt.directory.entries:
                if rid.struct.Id != 27:
                    continue
                for lang in rid.directory.entries:
                    d = lang.data.struct
                    data = pe.get_data(d.OffsetToData, d.Size)
                    off = pe.get_offset_from_rva(d.OffsetToData)
                    return data, off, "PE resource RCDATA #27"
    except Exception:
        pass
    return None


def get_overlay(buf):
    """Return (overlay_bytes, file_offset), or None."""
    if buf[:2] != b"MZ" or len(buf) < 0x40:
        return None
    try:
        e_lfanew = struct.unpack("<I", buf[0x3C:0x40])[0]
        if buf[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            return None
        coff = e_lfanew + 4
        (nsec,) = struct.unpack("<H", buf[coff + 2 : coff + 4])
        (opt_size,) = struct.unpack("<H", buf[coff + 16 : coff + 18])
        sec_off = coff + 20 + opt_size
        end = None
        for i in range(nsec):
            off = sec_off + i * 40
            raw_size, raw_ptr = struct.unpack("<II", buf[off + 16 : off + 24])
            e = raw_ptr + raw_size
            if end is None or e > end:
                end = e
        if end is None or end >= len(buf) or end == 0:
            return None
        return buf[end:], end
    except Exception:
        return None


def quick_validate(region):
    """Check that a candidate region parses fully as a Nuitka payload."""
    try:
        info = parse_region(region, verify=True)
    except Exception:
        return False
    return info is not None and len(info.entries) >= 1


def discover(buf, scan_all=False):
    """Locate the payload. Returns (region, header_file_offset, description)."""
    res = get_rcdata_27(buf)
    if res and res[0][:3] in (b"KAX", b"KAY"):
        return res[0], res[1], res[2]

    ov = get_overlay(buf)
    if ov and ov[0][:3] in (b"KAX", b"KAY"):
        return ov[0], ov[1], "PE overlay"

    if len(buf) > 8:
        (trailer,) = struct.unpack("<Q", buf[-8:])
        start = len(buf) - 8 - trailer
        if 0 < start < len(buf) - 8 and buf[start : start + 3] in (b"KAX", b"KAY"):
            return buf[start:], start, "EOF u64 size trailer"

    # last resort: raw scan for the header (payload merged into a section).
    # Note: flag 'Y' is followed by a zstd frame only in single-stream builds;
    # archive builds keep the TOC in plain text right after the header.
    candidates = []
    for magic in (b"KAY", b"KAX"):
        pos = 0
        while True:
            i = buf.find(magic, pos)
            if i < 0:
                break
            pos = i + 1
            candidates.append(i)
            if len(candidates) > (512 if scan_all else 64):
                break
    for i in candidates:
        if quick_validate(buf[i:]):
            return buf[i:], i, "raw scan (embedded at offset %d)" % i
    return None


def identify_container(buf):
    """Best-effort guess of what a non-Nuitka binary actually is."""
    if len(buf) > 8192 and b"MEI\x0c\x0b\x0a\x0b\x0e" in buf[-8192:]:
        return "PyInstaller (MEI cookie in trailer) — use pyinstxtractor, not this tool"
    if buf[:2] == b"MZ" and pefile is not None:
        try:
            pe = pefile.PE(data=buf, fast_load=True)
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            dlls = {
                d.dll.decode().lower() for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
            }
            if pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress:
                return ".NET (CLR) application — no Nuitka payload"
            qt = sorted(d for d in dlls if "qt6" in d or "qt5" in d)
            mingw = sorted(
                d
                for d in dlls
                if d.startswith(("libstdc", "libgcc", "libwinpthread", "msvcrt"))
            )
            py = sorted(d for d in dlls if re.match(r"python\d+", d))
            if qt:
                kind = "native C++/Qt application (%s)" % (
                    "MinGW: " + ", ".join(mingw[:3]) if mingw else "MSVC"
                )
                return kind + " — the high-entropy .rdata is compressed Qt resources, not a payload"
            if py:
                return "CPython-embedding executable (%s), but not a Nuitka onefile" % ", ".join(py)
            if mingw:
                return "native C/C++ MinGW application — no Nuitka payload"
        except Exception:
            pass
    if buf[:4] == b"\x7fELF":
        return "Linux ELF binary — not a Nuitka onefile"
    return "unrecognized format: no Nuitka onefile signature in this file"


# --------------------------------------------------------------------------
# payload parsing
# --------------------------------------------------------------------------

class Reader:
    def __init__(self, buf, pos=0):
        self.buf = buf
        self.pos = pos

    def name(self, encoding):
        if encoding == "utf-16le":
            chars = []
            while self.pos + 2 <= len(self.buf):
                (c,) = struct.unpack("<H", self.buf[self.pos : self.pos + 2])
                self.pos += 2
                if c == 0:
                    break
                chars.append(chr(c))
                if len(chars) > 32768:
                    raise ValueError("name too long")
            return "".join(chars)
        end = self.buf.find(b"\x00", self.pos)
        if end < 0:
            raise ValueError("unterminated name")
        s = self.buf[self.pos : end].decode("utf-8", errors="strict")
        self.pos = end + 1
        return s

    def u64(self):
        if self.pos + 8 > len(self.buf):
            raise ValueError("truncated u64")
        (v,) = struct.unpack("<Q", self.buf[self.pos : self.pos + 8])
        self.pos += 8
        return v

    def u32(self):
        if self.pos + 4 > len(self.buf):
            raise ValueError("truncated u32")
        (v,) = struct.unpack("<I", self.buf[self.pos : self.pos + 4])
        self.pos += 4
        return v

    def byte(self):
        if self.pos + 1 > len(self.buf):
            raise ValueError("truncated byte")
        v = self.buf[self.pos]
        self.pos += 1
        return v


def plausible_name(name):
    if not name or len(name) > 4096:
        return False
    for c in name:
        o = ord(c)
        if o < 0x20 or o == 0x7F:
            return False  # control chars: misalignment artifact
        if 0xD800 <= o <= 0xDFFF:
            return False  # lone surrogates: misalignment artifact
        if 0xE000 <= o <= 0xF8FF:
            return False  # private use area: misalignment artifact
    if name.strip("/\\.") == "":
        return False
    return True


def parse_entries(plain, encoding, has_flags, has_checksums, has_csize, verify):
    """Parse the TOC out of `plain` bytes. Returns (entries, endpos)."""
    r = Reader(plain)
    entries = []
    while True:
        name = r.name(encoding)
        if name == "":
            # structural sanity: the terminator must sit at the end of the TOC
            if has_csize:
                if r.pos < len(plain) - 16:
                    raise ValueError("archive TOC ends %d bytes before body end" % (len(plain) - r.pos))
            elif r.pos < len(plain) - 65536:
                raise ValueError("stream TOC ends far before stream end")
            return entries, r.pos  # clean terminator
        if not plausible_name(name):
            raise ValueError("implausible name %r" % name[:60])
        flags = r.byte() if has_flags else 0
        size = r.u64()
        crc = r.u32() if has_checksums else None
        csize = r.u32() if has_csize else None
        data_off = r.pos

        if has_csize:
            if csize > len(plain) - data_off:
                raise ValueError("implausible csize for %r" % name[:60])
        else:
            if size > len(plain) - data_off:
                raise ValueError("implausible size for %r" % name[:60])

        if has_csize and verify and not entries:
            # archive mode: sanity-decompress the first frame, check size
            decompress_frame(plain[data_off : data_off + csize], expected_size=size)

        if verify and crc is not None and not has_csize:
            blob = plain[data_off : data_off + size]
            if (zlib.crc32(blob) or 1) != crc:
                raise ValueError("crc mismatch for %r" % name[:60])

        entries.append(Entry(name, size, crc, csize, data_off))
        r.pos += csize if has_csize else size


def try_parse(plain, compressed_flag, verify, max_entries=0, allow_csize=True, require_csize=False):
    """Try all layout variants. Returns PayloadInfo or raises ValueError."""
    errors = []
    for encoding in ("utf-16le", "utf-8"):
        for has_flags in (False, True):
            for has_checksums in (False, True):
                for has_csize in (False, True):
                    if has_csize and (compressed_flag != "Y" or not allow_csize):
                        continue  # per-file frames only exist in compressed archive builds
                    if require_csize and not has_csize:
                        continue  # archive body: the TOC must be the csize variant
                    try:
                        if max_entries:
                            # limit: parse few entries then force a fake stop
                            saved = plain
                            entries, endpos = [], 0
                            r = Reader(plain)
                            ok = True
                            for _ in range(max_entries):
                                name = r.name(encoding)
                                if name == "":
                                    break
                                if not plausible_name(name):
                                    ok = False
                                    break
                                if has_flags:
                                    r.byte()
                                size = r.u64()
                                crc = r.u32() if has_checksums else None
                                csize = r.u32() if has_csize else None
                                if (csize if has_csize else size) > len(plain) - r.pos:
                                    ok = False
                                    break
                                entries.append(Entry(name, size, crc, csize, r.pos))
                                r.pos += csize if has_csize else size
                            if not ok or not entries:
                                raise ValueError("quick parse failed")
                            info = PayloadInfo()
                            info.compressed = compressed_flag
                            info.archive = has_csize
                            info.has_checksums = has_checksums
                            info.name_encoding = encoding
                            info.entries = entries
                            info.plain = plain
                            return info
                        entries, endpos = parse_entries(
                            plain, encoding, has_flags, has_checksums, has_csize, verify
                        )
                    except (ValueError, UnicodeDecodeError, struct.error, RuntimeError) as e:
                        errors.append("%s/%s: %s" % (encoding, "archive" if has_csize else "stream", e))
                        continue
                    if not entries:
                        continue
                    info = PayloadInfo()
                    info.compressed = compressed_flag
                    info.archive = has_csize
                    info.has_checksums = has_checksums
                    info.name_encoding = encoding
                    info.entries = entries
                    info.plain = plain
                    return info
    raise ValueError("no layout matched (%s)" % "; ".join(errors[:3]))


def parse_region(region, verify=True, max_entries=0):
    """Parse a payload region starting at the 'KA[XY]' header."""
    if region[:2] != b"KA" or region[2:3] not in (b"X", b"Y"):
        raise ValueError("not a Nuitka payload header")
    flag = region[2:3].decode()
    body = region[3:]

    if flag == "Y":
        # archive layout first: TOC is plain, each file an independent zstd frame
        try:
            info = try_parse(body, "Y", verify, max_entries, allow_csize=True, require_csize=True)
            last = info.entries[-1]
            info.body_len = (
                last.data_offset
                + (last.compressed_size or 0)
                + (2 if info.name_encoding == "utf-16le" else 1)
            )
            return info
        except (ValueError, RuntimeError):
            pass
        # single stream: TOC + data all inside one (or more) zstd frames
        try:
            plain, consumed = decompress_all_frames(body)
        except RuntimeError:
            raise
        except Exception as e:
            raise ValueError("body is neither a plain archive TOC nor a zstd stream (%s)" % e)
        info = try_parse(plain, "Y", verify, max_entries, allow_csize=False)
        info.body_len = consumed
        return info
    else:
        info = try_parse(body, "X", verify, max_entries, allow_csize=False)
        last = info.entries[-1]
        info.body_len = last.data_offset + last.size + (2 if info.name_encoding == "utf-16le" else 1)
        return info


# --------------------------------------------------------------------------
# extraction
# --------------------------------------------------------------------------

def safe_relpath(name):
    name = name.replace("\\", "/")
    name = re.sub(r"^[A-Za-z]:", "", name)
    name = name.lstrip("/")
    parts = [p for p in name.split("/") if p not in ("", ".", "..")]
    if not parts:
        raise ValueError("unsafe path")
    return os.path.join(*parts)


def entry_data(info, e):
    if info.archive:
        raw = info.plain[e.data_offset : e.data_offset + e.compressed_size]
        return decompress_frame(raw, expected_size=e.size)
    return info.plain[e.data_offset : e.data_offset + e.size]


def detect_python_version(entries):
    for e in entries:
        m = re.match(r"python(\d)(\d\d)\.(dll|so)", os.path.basename(e.name), re.I)
        if m:
            return "%d.%d" % (int(m.group(1)), int(m.group(2)))
    return None


def write_manifest(outdir, info):
    """Write a JSON manifest of the TOC (order, sizes, CRC32) next to the files."""
    import json

    entries = []
    for i, e in enumerate(info.entries):
        try:
            data = entry_data(info, e)
        except Exception:
            data = None
        entries.append(
            {
                "index": i,
                "name": e.name,
                "size": e.size,
                "crc32": ("%08x" % (zlib.crc32(data) if data is not None else 0)),
                "crc32_stored": ("%08x" % e.crc32) if e.crc32 is not None else None,
                "content_ok": data is not None and len(data) == e.size,
            }
        )
    path = os.path.join(outdir, "_tocorator_manifest.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "target_compression": info.compressed,
                "archive_mode": info.archive,
                "name_encoding": info.name_encoding,
                "entry_count": len(info.entries),
                "entries": entries,
            },
            f,
            indent=1,
            ensure_ascii=False,
        )
    return path


DLL_LAUNCHER_TEMPLATE = '''\
# -*- coding: utf-8 -*-
# Launcher generated by TOCORATOR (by dimareverse) for Nuitka "DLL-mode" dists.
# The original onefile payload did NOT contain an .exe: the Nuitka bootstrap
# loaded "{dll}" and called its "run_code(argc, argv)" export.
# This script does the same, so the extracted folder is runnable.
import ctypes
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
os.add_dll_directory(HERE)
os.environ.setdefault("NUITKA_ONEFILE_DIRECTORY", HERE)

dll = ctypes.WinDLL(os.path.join(HERE, {dll!r}))
run_code = dll.run_code
run_code.restype = ctypes.c_int
run_code.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_wchar_p)]

argv = [os.path.join(HERE, {dll!r})] + sys.argv[1:]
argv_buf = (ctypes.c_wchar_p * len(argv))(*argv)
sys.exit(run_code(len(argv), argv_buf))
'''


def write_dll_launcher(outdir, dll_name):
    """DLL-mode onefile: generate a launcher that mimics the Nuitka bootstrap."""
    path = os.path.join(outdir, "RUN_APP.pyw")
    with open(path, "w", encoding="utf-8") as f:
        f.write(DLL_LAUNCHER_TEMPLATE.format(dll=dll_name))
    return path


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Statically extract the payload embedded in a Nuitka onefile binary "
        "(the target is never executed)."
    )
    ap.add_argument("target", help="the onefile executable")
    ap.add_argument("-o", "--outdir", help="output directory (default: <target>.extracted)")
    ap.add_argument("--list", action="store_true", help="only list entries, write nothing")
    ap.add_argument("--info", action="store_true", help="print payload info only")
    ap.add_argument("--no-verify", action="store_true", help="skip CRC32/frame verification")
    ap.add_argument("--scan", action="store_true", help="force raw header scan for discovery")
    ap.add_argument("--dump-payload", metavar="FILE", help="write the raw payload region to FILE")
    args = ap.parse_args(argv)

    if not os.path.isfile(args.target):
        ap.error("no such file: %s" % args.target)

    with open(args.target, "rb") as f:
        buf = f.read()

    found = discover(buf, scan_all=args.scan)
    if not found:
        print("ERROR: no Nuitka onefile payload found (try --scan).", file=sys.stderr)
        if not args.list and not args.info:
            print("This file is probably not a Nuitka onefile: %s" % identify_container(buf), file=sys.stderr)
        return 1
    region, header_off, where = found

    try:
        info = parse_region(region, verify=not args.no_verify)
    except Exception as e:  # keep it friendly whatever the parser trips on
        print("ERROR: %s" % e, file=sys.stderr)
        return 1

    info.offset = header_off
    info.location = where
    info.length = 3 + info.body_len

    total_u = sum(e.size for e in info.entries)
    total_c = sum(e.compressed_size or e.size for e in info.entries)

    print("Target          : %s" % args.target)
    print("File size       : %s" % human(len(buf)))
    print("Payload         : %s | header at offset %d | %s" % (where, header_off, human(info.length)))
    print("Compression     : %s (%s)" % (
        "zstd" if info.compressed == "Y" else "stored",
        "archive, per-file frames" if info.archive else "single stream",
    ))
    print("TOC             : %d entries | %s uncompressed | %s stored | names: %s%s" % (
        len(info.entries),
        human(total_u),
        human(total_c),
        info.name_encoding,
        " | crc32 present" if info.has_checksums else "",
    ))
    pv = detect_python_version(info.entries)
    if pv:
        print("Embedded Python : CPython %s" % pv)
    print()

    if args.dump_payload:
        with open(args.dump_payload, "wb") as f:
            f.write(region[: info.length])
        print("Raw payload region written to %s" % args.dump_payload)

    if args.info:
        return 0

    if args.list:
        for e in sorted(info.entries, key=lambda e: -e.size):
            print("%10s  %s" % (human(e.size), e.name))
        return 0

    outdir = args.outdir or (os.path.splitext(args.target)[0] + ".extracted")
    os.makedirs(outdir, exist_ok=True)

    written, failures, verified = 0, [], 0
    for e in info.entries:
        try:
            rel = safe_relpath(e.name)
            data = entry_data(info, e)
        except (ValueError, RuntimeError) as ex:
            failures.append((e.name, str(ex)))
            continue
        if e.crc32 is not None:
            if (zlib.crc32(data) or 1) == e.crc32:
                verified += 1
            else:
                failures.append((e.name, "crc32 mismatch"))
        dest = os.path.join(outdir, rel)
        os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
        with open(dest, "wb") as f:
            f.write(data)
        written += 1

    print("Extracted %d/%d files to: %s" % (written, len(info.entries), os.path.abspath(outdir)))
    if info.has_checksums:
        print("CRC32 verified  : %d/%d" % (verified, len(info.entries)))

    # extras: manifest + DLL-mode launcher
    try:
        mpath = write_manifest(outdir, info)
        print("Manifest        : %s" % mpath)
    except Exception as e:
        print("Manifest        : failed (%s)" % e, file=sys.stderr)
    first = info.entries[0] if info.entries else None
    if first is not None and first.name.lower().endswith(".dll") and not any(
        e.name.lower().endswith(".exe") for e in info.entries
    ):
        try:
            lpath = write_dll_launcher(outdir, first.name)
            print("DLL-mode dist   : launcher written -> %s (run: python RUN_APP.pyw)" % lpath)
        except Exception as e:
            print("Launcher        : failed (%s)" % e, file=sys.stderr)

    if failures:
        print("Failures        : %d" % len(failures))
        for name, why in failures[:10]:
            print("  %s: %s" % (name, why))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
