# chrome-incognito-residue

Chrome incognito residue recovery from Windows process memory. Two independent
implementations in Rust and C that recover Chrome incognito traces: page titles
from `explorer.exe` memory after Chrome has exited, and full URLs from the
running Chrome main process.

It classifies incognito candidates against the on disk History database, uses
OPSEC minded defaults (native ntdll calls, heap only scanning, History only disk
reads), and prints a boxed table. Discord is not required.

## What it does

Chrome sets the top level window title to `<page title> - Google Chrome`
(or `host:port/path - Google Chrome` when the page has no `<title>`).
explorer.exe copies that caption for the taskbar. After Chrome exits the
UTF-16LE string stays in explorer's private read/write heap until reused.

1. Enumerate `explorer.exe` (Toolhelp32), or take one PID with `--pid`.
2. Open the target with ntdll `NtOpenProcess` (access `0x410`:
   `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`).
3. Walk with `NtQueryVirtualMemory(MemoryBasicInformation)`; by default only
   `MEM_PRIVATE + PAGE_READWRITE` regions. `--all-regions` restores the broad
   readable/non image rule.
4. Read with `NtReadVirtualMemory` in 16 MB chunks (4 KB carry) and search for
   `" - Google Chrome"` in UTF-16LE and ASCII.
5. Walk back to the string start (printable ASCII only), clean, dedupe, count
   copies.
6. Classify each title against the Chrome profile on disk: found in the
   History database = `normal`, absent = `incognito` candidate. Default reads
   only `History`, `History-journal`, `History-wal`; `--disk-all-files` opts
   into a whole profile walk.
7. By default it also finds the running Chrome main process (`chrome.exe`
   whose parent is not `chrome.exe`), scans its readable non image regions,
   extracts `http(s)://` URLs in ASCII and UTF-16LE with noise, template and
   resource filters, keeps URLs with at least 3 copies,
   and classifies them against the History files. If Chrome is not running
   this step is skipped silently. URL rows use the same list format with the
   URL in the last column; JSON adds a `urls` array.

## Build

Rust:

```powershell
cd rust
cargo build --release
```

C (x86_64):

```
gcc -std=c11 -O2 -Wall -Wextra -s -fno-ident -fno-asynchronous-unwind-tables -fno-unwind-tables -o poc_explorer.exe poc_explorer.c
```

MSVC: `cl /O2 /W4 poc_explorer.c`. The source refuses 32-bit builds (`#error`).

## Usage

```
poc-explorer.exe                          explorer.exe titles + running Chrome URLs
poc-explorer.exe --pid <pid>              scan one process
poc-explorer.exe --user-data-dir <path>   Chrome User Data root or a profile dir
poc-explorer.exe --no-disk-check          skip incognito/normal classification
poc-explorer.exe --json                   JSON output
poc-explorer.exe --all-regions            LOUD: broad readable/non image scan
poc-explorer.exe --disk-all-files         LOUD: classify against all profile files
```

Default profile root is `%LOCALAPPDATA%\Google\Chrome\User Data`; profile dirs
are the root itself and/or direct children containing a `History` database.

## Output

Text output is one box table with one row per recovered title or URL. Titles
first, then URLs, all in the same `text` column:

```
┌───────────┬────────┬─────────┬───────┬────────────────┬────────────┬──────────────────────────────────────────────────────────────┐
│ class     │ copies │ utf16le │ ascii │ addr           │ region     │ text                                                         │
├───────────┼────────┼─────────┼───────┼────────────────┼────────────┼──────────────────────────────────────────────────────────────┤
│ incognito │     12 │      12 │     0 │ 0x9E7F420      │ PRIVATE RW │ single box check 7749 - Google Search                       │
│ normal    │      2 │       2 │     0 │ 0xAC1E17C0     │ PRIVATE RW │ Google Search                                                │
│ incognito │     66 │       7 │    59 │ 0x248A5A3A94C  │ MAPPED RW  │ https://www.google.com/search?q=single+box+check+7749&..     │
└───────────┴────────┴─────────┴───────┴────────────────┴────────────┴──────────────────────────────────────────────────────────────┘
```

Columns: class, copies, UTF-16LE copies, ASCII copies, first hit address,
region, text (page title or URL). The text column is capped at 100 characters
and ends with `..` when truncated; `--json` keeps full untruncated values in
separate `titles` and `urls` arrays. Both `incognito` and `normal` rows are
always listed. Nothing is printed when no rows are found. Errors and warnings
go to stderr.

JSON (`--json`) is an array of process objects; each has `titles` and `urls`
arrays; warnings go to stderr:

```json
[
  {
    "process": "explorer.exe",
    "pid": 13100,
    "ok": true,
    "error": null,
    "bytes_read": 269202432,
    "regions_read": 639,
    "queries": 5214,
    "reads": 640,
    "elapsed_ms": 830,
    "profile": "C:\\Users\\...\\User Data",
    "disk_files": 1,
    "disk_bytes": 212992,
    "titles": [
      {"title": "Safety warning", "class": "incognito", "copies": 1, "utf16le": 1,
       "ascii": 0, "first_address": "0x7FC41390", "first_region": "PRIVATE RW"}
    ]
  }
]
```

## Limits / extension points

- **Titles only.** No visit time, order, or URL to title pairing. A titleless
  page leaks `host:port/path` (no scheme) through the window title.
- **Titles are ASCII only.** Allowing arbitrary non ASCII code units would
  glue adjacent heap garbage onto titles, so non ASCII titles are truncated or
  rejected; add a plausibility check if you need them.
- **Classification is heuristic.** The title's first 60 character core must
  appear (UTF-8 or UTF-16LE) in a History database file (or any profile file
  with `--disk-all-files`). Titles stored only in `Sessions`/`Tabs` after a
  history clear, or truncated fragments shorter than the core, classify as
  incognito; a wrong `--user-data-dir` mislabels another profile's normal
  titles as incognito. Recovered rows are candidates, not proof.
- **Volatile.** Residue lasts minutes to tens of minutes depending on heap
  reuse; scan soon after Chrome exits.
- **Other Chromium browsers.** Change `SUFFIX` / `SUFFIX_A`+`SUFFIX_W` in both
  sources (`" - Google Chrome"` -> `" - Microsoft Edge"`, `" - Brave"`, ...).
- **Live Chrome URLs.** URLs only exist while Chrome is running (main browser
  process memory, read with the broad readable/non image rule). After Chrome
  exits only explorer's title copies remain. URL rows are classified by a
  host+path or search term needle against the History files, so they are
  candidates like titles; font licence and telemetry URLs that pass the noise
  filter can appear alongside real page URLs.
- **OPSEC left on the table.** Kernel level process access telemetry cannot be
  avoided while reading another process; direct syscalls, API name hashing
  instead of XOR, and title/suffix string obfuscation are further steps.

## Credits & Resources

- Recovering Chrome Incognito History from Discord (2026-12-16):
  https://www.inversecos.com/2026/12/recovering-chrome-incognito-history.html

- incognito2timeline:
  https://github.com/inversecos/incognito2timeline
