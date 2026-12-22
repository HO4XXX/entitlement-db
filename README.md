<img width="2267" height="1139" alt="screenshot2" src="https://github.com/user-attachments/assets/397c327e-8dca-4e9b-bccb-20a86cb368ed" />
<img width="2267" height="1139" alt="screenshot1" src="https://github.com/user-attachments/assets/b8884741-9511-47d7-ab99-87bbecc7cffe" />
# Entitlement DB

Local macOS Mach-O inventory and search. Requires Python 3.9+ and Apple's
Command Line Tools (`xcode-select --install` if needed). No pip packages,
frontend build, or external database server.

```sh
python3 entitlements.py
```

With no arguments, the first run scans the startup disk if the database is
missing. It then starts the web app and opens <http://127.0.0.1:8765/>.
Subsequent runs open the existing snapshot. Stop the server with Ctrl+C.

```sh
# Update the startup-disk snapshot. Unchanged binaries are reused.
python3 entitlements.py scan

# Force fresh inspection, including app icons and bundle metadata.
python3 entitlements.py scan --refresh

# Inspect just selected directories or individual files in a separate database.
python3 entitlements.py --db apps.sqlite3 scan /Applications /System/Applications /bin/ls
python3 entitlements.py --db apps.sqlite3 serve --port 8766 --open
```

**Each completed scan replaces the selected database's inventory** with the
files found under the supplied roots. An interrupted or empty scan keeps the
last completed snapshot. You can scan in another terminal while browsing;
reload the page after the scan finishes. `scan -j 3` limits inspection to
three workers. `serve --port 0` selects an available loopback port.

## Search

- **Binaries:** Press ⌘K and type a substring of an application name, path,
  entitlement key or value, bundle or signing identifier, certificate
  authority, team ID, or CDHash. Filters narrow results by file type,
  signature, architecture, and presence of entitlements.
- **Inspector:** Switch architectures, expand arrays and dictionaries, view
  or copy JSON, and inspect code signing and file metadata. The table counts
  unique keys across all architectures. The inspector shows one architecture
  at a time, initially one matching the search and filters.
- **Entitlements:** Search individual keys, see how many distinct binaries
  declare each one, and open a matching binary. Clicking a key in the
  inspector also filters the binary list by that exact key.
- Click the macOS version in the header to see the exact build, kernel,
  processor, architecture, hardware model, scan times, roots, and coverage.
  The copy button exports this metadata as JSON. System details describe the
  Mac that ran the scan, even when viewing the database on another machine.
  Older snapshots show **Last scan** until you run a new scan.

## Coverage and storage

The scanner checks file headers, including non-executable files, for thin or
universal Mach-O code. It uses `lipo` to enumerate CPU architectures and
`codesign -d` to read signatures and entitlements without launching the
scanned programs. Metal GPU programs are inspected as whole files. Signature
labels describe the displayed signing metadata, not a trust or validity check.

The default `/` walk includes active system cryptexes and skips symlinks,
special files, offline placeholders, virtual directories, `/System/Volumes`,
and `/Volumes`. Pass a mounted volume as an explicit scan root to include it.
This is an inventory of readable standalone files; it does not unpack archives
or extract libraries that exist only inside the dyld shared cache. macOS
privacy controls and filesystem permissions can limit coverage. If needed,
grant the terminal Full Disk Access, restart it, and rescan.

The default `entitlements.sqlite3` sits next to the script. `binaries` stores
paths, file metadata and app details. `signatures` has a row per architecture
with signing metadata, raw `codesign` diagnostics and inspection errors.
`entitlements` stores each key and its JSON value by signature ID. Binary
plist data and dates use `$data` (base64) and `$date` objects. `metadata`
holds scan statistics. The web server opens SQLite read-only and binds only
to `127.0.0.1`.
