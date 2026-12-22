#!/usr/bin/env python3
"""Scan macOS binaries and browse the resulting SQLite snapshot locally."""

import argparse
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import sys
from urllib.parse import parse_qsl, urlsplit
import webbrowser

from scanner import scan


ROOT = Path(__file__).resolve().parent
ASSETS = {"/": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/style.css": ("style.css", "text/css; charset=utf-8"),
          "/logo.svg": ("logo.svg", "image/svg+xml")}


def connect(path):
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    db.create_function("fold", 1, lambda s: s.casefold() if s else "")
    db.execute("BEGIN")
    return db


def overview(db):
    row = db.execute("SELECT value FROM metadata WHERE key='scan'").fetchone()
    if not row:
        raise ValueError("No completed scan")
    data = json.loads(row[0])
    for key, query in [
        ("kinds", "SELECT DISTINCT kind FROM binaries ORDER BY kind"),
        ("arches", "SELECT DISTINCT arch FROM signatures ORDER BY arch"),
        ("statuses", "SELECT DISTINCT status FROM signatures ORDER BY status"),
    ]:
        data[key] = [r[0] for r in db.execute(query)]
    data["keys"] = db.execute("SELECT COUNT(DISTINCT key) FROM entitlements").fetchone()[0]
    return data


def listing(db, params, keys=False):
    where = ["1"]
    args = {}
    for key, field in (("kind", "b.kind"), ("status", "s.status"), ("arch", "s.arch")):
        if params.get(key):
            where.append(f"{field}=:{key}")
            args[key] = params[key]
    if params.get("has") == "1":
        where.append("EXISTS (SELECT 1 FROM entitlements WHERE signature_id=s.id)")
    if params.get("key"):
        where.append("EXISTS (SELECT 1 FROM entitlements WHERE signature_id=s.id AND key=:key)")
        args["key"] = params["key"]
    if params.get("q", "").strip():
        args["q"] = params["q"].strip().casefold()
        if keys:
            where.append("instr(fold(e.key), :q)")
        else:
            where.append("""(instr(fold(b.path), :q) OR instr(fold(b.name), :q)
                OR instr(fold(b.bundle_id), :q) OR instr(fold(s.identifier), :q)
                OR instr(fold(s.team), :q) OR instr(fold(s.authorities), :q)
                OR instr(fold(s.cdhash), :q)
                OR EXISTS (SELECT 1 FROM entitlements e WHERE e.signature_id=s.id
                      AND (instr(fold(e.key), :q) OR instr(fold(e.value_json), :q))))""")
    direction = "DESC" if params.get("desc") == "1" else "ASC"
    if keys:
        columns = "e.key, count(DISTINCT b.id) AS uses"
        join = "JOIN entitlements e ON e.signature_id=s.id"
        group = "e.key"
        order = "uses" if params.get("sort") == "count" else "e.key COLLATE NOCASE"
    else:
        # SQLite's single min() selects the other signature columns from that
        # same row: prefer the first architecture matching *all* filters.
        columns = """b.id, b.name, b.kind, b.path, b.icon IS NOT NULL AS icon,
            b.entitlement_count, min(s.id) AS signature_id, s.status, s.identifier, s.arch"""
        join = ""
        group = "b.id"
        order = {"count": "b.entitlement_count", "name": "b.name COLLATE NOCASE",
                 "status": "s.status"}.get(params.get("sort"), """
                 CASE WHEN b.kind != 'Application' THEN 2
                 WHEN b.path LIKE '/System/Applications/%' OR b.path LIKE '/Applications/%'
                 THEN 0 ELSE 1 END, b.name COLLATE NOCASE""")
    args["limit"] = max(1, min(100, int(params.get("limit", 30))))
    args["offset"] = max(0, min(2**63 - 1, int(params.get("offset", 0))))
    query = f"""SELECT {columns}, count(*) OVER () AS total
        FROM binaries b JOIN signatures s ON b.id=s.binary_id {join}
        WHERE {' AND '.join(where)} GROUP BY {group}
        ORDER BY {order} {direction}, {group} LIMIT :limit OFFSET :offset"""
    rows = [dict(row) for row in db.execute(query, args)]
    total = rows[0]["total"] if rows else 0
    for row in rows:
        del row["total"]
    return {"total": total, "items": rows}


def detail(db, bid):
    row = db.execute("""SELECT id,path,name,kind,app,bundle_id,version,size,
        mtime_ns/1000000 AS modified,icon IS NOT NULL AS icon,entitlement_count
        FROM binaries WHERE id=?""", (bid,)).fetchone()
    if not row:
        return None
    item = dict(row)
    item["signatures"] = []
    for sig in db.execute("SELECT * FROM signatures WHERE binary_id=? ORDER BY id", (bid,)):
        values = db.execute("SELECT key,value_json FROM entitlements WHERE signature_id=? ORDER BY key",
                            (sig["id"],))
        item["signatures"].append(dict(sig, entitlements={k: json.loads(v) for k, v in values}))
    return item


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Keep searches out of the console.

    def send(self, data, mime="application/json", status=200):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "private, max-age=3600" if mime == "image/png" else "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        try:
            if self.headers.get("Host") not in self.server.hosts:
                return self.send({"error": "Invalid host"}, status=403)
            url = urlsplit(self.path)
            if url.path in ASSETS:
                file, mime = ASSETS[url.path]
                return self.send((ROOT / "web" / file).read_bytes(), mime)
            params = dict(parse_qsl(url.query, max_num_fields=20))
            with contextlib.closing(connect(self.server.database)) as db:
                if url.path == "/api/scan":
                    return self.send(overview(db))
                if url.path in ("/api/binaries", "/api/keys"):
                    return self.send(listing(db, params, url.path == "/api/keys"))
                if url.path == "/api/detail":
                    item = detail(db, int(params.get("id", "")))
                    if item:
                        return self.send(item)
                if url.path == "/api/icon":
                    row = db.execute("SELECT icon FROM binaries WHERE id=?",
                                     (int(params.get("id", "")),)).fetchone()
                    if row and row[0]:
                        return self.send(row[0], "image/png")
            self.send({"error": "Not found. Refresh if the database was rescanned."}, status=404)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (ValueError, OverflowError):
            self.send({"error": "Invalid request"}, status=400)
        except sqlite3.Error as exc:
            print(exc, file=sys.stderr)
            self.send({"error": "Cannot read the database"}, status=500)


def serve(database, port, open_browser):
    if not database.is_file():
        raise SystemExit("No database yet. Run 'python3 entitlements.py scan' first.")
    try:
        with contextlib.closing(connect(database)) as db:
            overview(db)
    except (sqlite3.Error, ValueError) as exc:
        raise SystemExit(f"Cannot open snapshot ({exc}). Run a scan first.")
    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        server.database = database
        server.hosts = {f"{host}:{server.server_port}" for host in ("127.0.0.1", "localhost")}
        url = f"http://127.0.0.1:{server.server_port}/"
        print(f"Entitlement DB: {url}  (Ctrl+C to stop)", flush=True)
        if open_browser:
            webbrowser.open(url)
        server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=ROOT / "entitlements.sqlite3",
                        help="SQLite file (default: next to this script)")
    sub = parser.add_subparsers(dest="command")
    collect = sub.add_parser("scan", help="Replace the snapshot with the selected roots")
    collect.add_argument("paths", nargs="*", help="Files or directories; default: startup disk /")
    collect.add_argument("-j", "--jobs", type=int, default=min(6, os.cpu_count() or 2))
    collect.add_argument("--refresh", action="store_true", help="Reinspect even unchanged files")
    browser = sub.add_parser("serve", help="Browse an existing snapshot")
    browser.add_argument("--port", type=int, default=8765, help="Local port, or 0 for automatic")
    browser.add_argument("--open", action="store_true", help="Open the browser automatically")
    args = parser.parse_args()
    database = args.db.expanduser().resolve()
    os.umask(0o077)
    if args.command == "scan":
        if not 1 <= args.jobs <= 32:
            parser.error("--jobs must be between 1 and 32")
        scan(database, args.paths, args.jobs, args.refresh)
    elif args.command == "serve":
        if not 0 <= args.port <= 65535:
            parser.error("--port must be between 0 and 65535")
        serve(database, args.port, args.open)
    else:
        if not database.exists():
            scan(database, [], min(6, os.cpu_count() or 2), False)
        serve(database, 8765, True)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
    except (OSError, sqlite3.Error) as exc:
        sys.exit(str(exc))
