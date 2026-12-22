"""Local Mach-O inventory. Only Apple's inspection tools read the signatures."""

import base64
import concurrent.futures as futures
import datetime
import functools
import json
import os
import platform
import plistlib
import re
import sqlite3
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from xml.parsers.expat import ExpatError


SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS binaries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT UNIQUE NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
    app TEXT, bundle_id TEXT, version TEXT, icon BLOB,
    size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, ctime_ns INTEGER NOT NULL,
    entitlement_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS signatures (
    id INTEGER PRIMARY KEY, binary_id INTEGER NOT NULL REFERENCES binaries ON DELETE CASCADE,
    arch TEXT NOT NULL, status TEXT NOT NULL, identifier TEXT, team TEXT,
    authorities TEXT, cdhash TEXT, flags TEXT, raw TEXT, error TEXT,
    UNIQUE(binary_id, arch)
);
CREATE TABLE IF NOT EXISTS entitlements (
    signature_id INTEGER NOT NULL REFERENCES signatures ON DELETE CASCADE,
    key TEXT NOT NULL, value_json TEXT NOT NULL,
    PRIMARY KEY (signature_id, key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS by_key ON entitlements(key);
"""

THIN = {b"\xfe\xed\xfa\xce": ">", b"\xfe\xed\xfa\xcf": ">",
        b"\xce\xfa\xed\xfe": "<", b"\xcf\xfa\xed\xfe": "<"}
FAT = {b"\xca\xfe\xba\xbe": ">I", b"\xca\xfe\xba\xbf": ">Q",
       b"\xbe\xba\xfe\xca": "<I", b"\xbf\xba\xfe\xca": "<Q"}
KINDS = {1: "Object", 2: "Executable", 4: "Core", 5: "Executable",
         6: "Library", 7: "Library", 8: "Bundle", 11: "Extension",
         13: "GPU", 14: "GPU"}
SKIP = {"/dev", "/Volumes", "/System/Volumes", "/.vol", "/home", "/net",
        "/.nofollow", "/.resolve"}
SF_DATALESS = 0x40000000


def macho_kind(path):
    """Check the first member too: Java classes also start with CAFEBABE."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb", buffering=0) as f:
        header = f.read(32)
        if header[:4] in FAT and len(header) >= 24:
            offset, = struct.unpack_from(FAT[header[:4]], header, 16)
            if offset < 24 or offset > 2**63 - 1:
                return None
            f.seek(offset)
            header = f.read(32)
        endian = THIN.get(header[:4])
        if endian and len(header) >= 28:
            filetype, = struct.unpack_from(endian + "I", header, 12)
            return KINDS.get(filetype, "Other")
    return None


def candidates(roots, stats):
    def problem(exc):
        stats["unreadable"] += 1
        if stats["unreadable"] <= 5:
            print(f"Skipped: {exc}", file=sys.stderr)

    def visit(path, entry=None):
        try:
            info = entry.stat(follow_symlinks=False) if entry else os.stat(path)
            if info.st_flags & SF_DATALESS:
                stats["offline"] += 1
                return
            if stat.S_ISDIR(info.st_mode):
                with os.scandir(path) as children:
                    for child in children:
                        if child.path not in SKIP and not child.is_symlink():
                            yield from visit(child.path, child)
            elif stat.S_ISREG(info.st_mode) and info.st_size >= 28:
                # An explicit file root can be a symlink (e.g. /usr/local/bin).
                if entry is None and os.path.islink(path):
                    path = os.path.realpath(path)
                stats["files"] += 1
                kind = macho_kind(path)
                if kind:
                    path.encode("utf-8")
                    yield path, kind, info
        except (OSError, UnicodeError) as exc:
            problem(exc)

    for root in roots:
        yield from visit(root)
        if root == "/":
            # The active cryptexes (including Safari) are links into Preboot.
            for name in ("App", "OS", "Rosetta"):
                path = "/System/Cryptexes/" + name
                if os.path.islink(path) and os.path.isdir(path):
                    yield from visit(path)


def plist_json(obj):
    if isinstance(obj, bytes):
        return {"$data": base64.b64encode(obj).decode("ascii")}
    if isinstance(obj, datetime.datetime):
        return {"$date": obj.isoformat()}
    raise TypeError(type(obj).__name__)


def run_tool(args):
    return subprocess.run(args, capture_output=True, timeout=20,
                          env=dict(os.environ, LC_ALL="C"))


def system_metadata():
    """Record the scan host, even if the snapshot is later opened elsewhere."""
    def output(*args):
        try:
            proc = subprocess.run(args, capture_output=True, timeout=5,
                                  env=dict(os.environ, LC_ALL="C", SYSTEM_VERSION_COMPAT="0"))
            if proc.returncode == 0:
                return proc.stdout.decode("utf-8", "replace").strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
        return ""

    version = {}
    for line in output("/usr/bin/sw_vers").splitlines():
        key, _, value = line.partition(":")
        version[key] = value.strip()
    # A translated Python process may report x86_64 on an Apple silicon Mac.
    arm = output("/usr/sbin/sysctl", "-n", "hw.optional.arm64") == "1"
    return {
        "product": version.get("ProductName", "macOS"),
        "version": version.get("ProductVersion") or platform.mac_ver()[0],
        "version_extra": version.get("ProductVersionExtra"),
        "build": version.get("BuildVersion") or output("/usr/sbin/sysctl", "-n", "kern.osversion"),
        "kernel": f"{platform.system()} {platform.release()}",
        "architecture": "arm64" if arm else platform.machine(),
        "model": output("/usr/sbin/sysctl", "-n", "hw.model"),
        "processor": output("/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"),
    }


def inspect_signature(path, arch):
    result = {"arch": arch, "status": "Error", "values": {}}
    try:
        # Level 4 mixes human-readable launch constraints into the plist stream.
        # Metal GPU programs have no CPU architecture known to codesign.
        selection = [] if arch == "GPU" else ["--arch", arch]
        proc = run_tool(["/usr/bin/codesign", "-d", "--verbose=3", *selection,
                         "--xml", "--entitlements", "-", path])
        raw = result["raw"] = proc.stderr.decode("utf-8", "replace").strip()
        if proc.returncode:
            if "not signed at all" in raw:
                result["status"] = "Unsigned"
            else:
                result["error"] = raw or f"codesign exited {proc.returncode}"
            return result
        fields = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
        chain = re.findall(r"^Authority=(.+)$", raw, re.MULTILINE)
        flags = re.search(r"\bflags=(\S+)", raw)
        team = fields.get("TeamIdentifier")
        result.update(identifier=fields.get("Identifier"),
                      team=None if team == "not set" else team,
                      authorities="\n".join(chain), cdhash=fields.get("CDHash"),
                      flags=flags[1] if flags else None)
        if proc.stdout.strip():
            values = plistlib.loads(proc.stdout)
            if not isinstance(values, dict):
                raise ValueError("Expected an entitlement dictionary")
            result["values"] = {k: json.dumps(v, default=plist_json, ensure_ascii=False)
                                for k, v in values.items()}
        if fields.get("Signature") == "adhoc" or "adhoc" in (result["flags"] or ""):
            result["status"] = "Ad hoc"
        elif chain and (chain[0] in ("Software Signing", "macOS Software Signing")
                        or "Platform identifier" in fields and "Apple Root CA" in chain):
            result["status"] = "Apple"
        else:
            result["status"] = "Signed"
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError,
            plistlib.InvalidFileException, ExpatError) as exc:
        result["error"] = str(exc)
    return result


def read_icon(resources, name):
    """Extract a small embedded PNG without launching the app or an image converter."""
    if not name or Path(name).name != name:
        return None
    path = resources / (name if name.endswith(".icns") else name + ".icns")
    try:
        if not path.is_file() or path.is_symlink():
            return None
        with path.open("rb") as f:
            data = f.read(8 * 1024 * 1024)
        pos = 8
        icons = {}
        while pos + 8 <= len(data):
            key, size = struct.unpack_from(">4sI", data, pos)
            if size < 8 or pos + size > len(data):
                break
            if size <= 100000 and data[pos + 8:pos + 16] == b"\x89PNG\r\n\x1a\n":
                icons[key] = data[pos + 8:pos + size]
            pos += size
        for key in (b"ic07", b"ic12", b"ic13", b"ic11", b"icp6", b"icp5"):
            if key in icons:
                return icons[key]
    except OSError:
        pass
    return None


@functools.lru_cache(maxsize=2048)
def app_info(app):
    contents = app / "Contents"
    try:
        info = contents / "Info.plist"
        if info.is_file() and not info.is_symlink():
            with info.open("rb") as f:
                data = plistlib.loads(f.read(4 * 1024 * 1024))
            if isinstance(data, dict):
                return {k: v for k, v in data.items() if isinstance(v, str)}
    except (OSError, ValueError, plistlib.InvalidFileException, ExpatError):
        pass
    return {}


def inspect_binary(item, lipo):
    path, kind, info = item
    p = Path(path)
    app = next((d for d in p.parents if d.suffix.lower() == ".app"), None)
    meta = app_info(app) if app else {}
    name, icon = p.name, None
    if app and p.parent == app / "Contents/MacOS" and p.name == meta.get("CFBundleExecutable"):
        name, kind = app.stem, "Application"
        icon = read_icon(app / "Contents/Resources", meta.get("CFBundleIconFile", "AppIcon"))
    try:
        if kind == "GPU":
            arches = ["GPU"]
        else:
            result = run_tool([lipo, "-archs", path])
            arches = result.stdout.decode("utf-8", "replace").split()
            if result.returncode or not arches:
                raise ValueError(result.stderr.decode("utf-8", "replace").strip() or "No architectures")
            arches.sort(key=lambda arch: not arch.startswith(platform.machine()))
        signatures = [inspect_signature(path, arch) for arch in dict.fromkeys(arches)]
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        signatures = [dict(arch="Unknown", status="Error", error=str(exc), values={})]
    count = len({key for s in signatures for key in s["values"]})
    row = (path, name, kind, str(app) if app else None, meta.get("CFBundleIdentifier"),
           meta.get("CFBundleShortVersionString"), icon, info.st_size, info.st_mtime_ns,
           info.st_ctime_ns, count)
    return row, signatures


def save(db, row, signatures):
    db.execute("DELETE FROM binaries WHERE path = ?", (row[0],))
    bid = db.execute("""INSERT INTO binaries
        (path,name,kind,app,bundle_id,version,icon,size,mtime_ns,ctime_ns,entitlement_count)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)""", row).lastrowid
    for sig in signatures:
        fields = ("arch", "status", "identifier", "team", "authorities",
                  "cdhash", "flags", "raw", "error")
        sid = db.execute("""INSERT INTO signatures
            (binary_id,arch,status,identifier,team,authorities,cdhash,flags,raw,error)
            VALUES (?,?,?,?,?,?,?,?,?,?)""", (bid, *(sig.get(k) for k in fields))).lastrowid
        db.executemany("INSERT INTO entitlements VALUES (?,?,?)",
                       ((sid, k, v) for k, v in sig["values"].items()))


def scan(database, roots, jobs, refresh):
    if sys.platform != "darwin":
        raise SystemExit("Scanning requires macOS.")
    roots = list(dict.fromkeys(os.path.abspath(os.path.expanduser(p)) for p in roots or ["/"]))
    for root in roots:
        if not os.path.exists(root):
            raise SystemExit(f"Cannot access {root}")
    lipo = run_tool(["/usr/bin/xcrun", "--find", "lipo"]).stdout.decode().strip()
    if not lipo:
        raise SystemExit("Missing lipo. Install the Command Line Tools: xcode-select --install")
    stats = dict(roots=roots, files=0, unreadable=0, offline=0, binaries=0, reused=0, errors=0,
                 system=system_metadata(), started=int(time.time()))
    start = last = time.monotonic()
    db = sqlite3.connect(database)
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TEMP TABLE seen (path TEXT PRIMARY KEY)")
        pending = set()

        def finish_some():
            done, _ = futures.wait(pending, return_when=futures.FIRST_COMPLETED)
            pending.difference_update(done)
            for future in done:
                row, signatures = future.result()
                save(db, row, signatures)
                stats["errors"] += sum(s["status"] == "Error" for s in signatures)

        print(f"Scanning {', '.join(roots)} with {jobs} workers…", flush=True)
        with futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            for item in candidates(roots, stats):
                path, kind, info = item
                if not db.execute("INSERT OR IGNORE INTO seen VALUES (?)", (path,)).rowcount:
                    continue
                stats["binaries"] += 1
                if time.monotonic() - last > 3:
                    last = time.monotonic()
                    print(f"{stats['files']:,} files · {stats['binaries']:,} Mach-O binaries"
                          f" · {stats['reused']:,} reused", flush=True)
                cached = not refresh and db.execute("""
                    SELECT 1 FROM binaries b WHERE path=? AND size=? AND mtime_ns=? AND ctime_ns=?
                    AND NOT EXISTS (SELECT 1 FROM signatures WHERE binary_id=b.id AND status='Error')
                    """, (path, info.st_size, info.st_mtime_ns, info.st_ctime_ns)).fetchone()
                if cached:
                    stats["reused"] += 1
                    continue
                pending.add(pool.submit(inspect_binary, item, lipo))
                if len(pending) >= jobs * 3:
                    finish_some()
            while pending:
                finish_some()
        if not stats["binaries"]:
            raise SystemExit("No Mach-O binaries found. Previous snapshot kept.")
        db.execute("DELETE FROM binaries WHERE path NOT IN (SELECT path FROM seen)")
        stats.update(finished=int(time.time()), seconds=round(time.monotonic() - start, 1))
        db.execute("INSERT OR REPLACE INTO metadata VALUES ('scan', ?)", (json.dumps(stats),))
        db.commit()
        print(f"Saved {stats['binaries']:,} binaries in {stats['seconds']}s to {database}."
              f"\n{stats['unreadable']} unreadable paths, {stats['offline']} offline,"
              f" {stats['errors']} signature errors.")
    finally:
        db.close()
