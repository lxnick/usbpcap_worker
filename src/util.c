/* SPDX-License-Identifier: BSD-2-Clause */
#include "util.h"

#include <shlobj.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define FILETIME_UNIX_EPOCH 116444736000000000ULL

static uint64_t filetime_to_u64(const FILETIME *ft)
{
    return ((uint64_t)ft->dwHighDateTime << 32) | ft->dwLowDateTime;
}

static FILETIME u64_to_filetime(uint64_t v)
{
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(v & 0xFFFFFFFFu);
    ft.dwHighDateTime = (DWORD)(v >> 32);
    return ft;
}

uint64_t util_now_unix_us(void)
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    return (filetime_to_u64(&ft) - FILETIME_UNIX_EPOCH) / 10u;
}

static int to_local(uint64_t unix_us, SYSTEMTIME *local, int *offset_minutes)
{
    uint64_t utc_ticks = unix_us * 10u + FILETIME_UNIX_EPOCH;
    FILETIME utc_ft = u64_to_filetime(utc_ticks);
    SYSTEMTIME utc_st;
    FILETIME local_ft;

    if (!FileTimeToSystemTime(&utc_ft, &utc_st)) return 0;
    if (!SystemTimeToTzSpecificLocalTime(NULL, &utc_st, local)) return 0;
    if (!SystemTimeToFileTime(local, &local_ft)) return 0;
    /* local_ft lost sub-millisecond precision; round the offset to minutes */
    {
        int64_t diff = (int64_t)filetime_to_u64(&local_ft) - (int64_t)(utc_ticks - (utc_ticks % 10000u));
        *offset_minutes = (int)((diff + (diff >= 0 ? 300000000LL : -300000000LL)) / 600000000LL);
    }
    return 1;
}

void util_unix_us_to_iso_local(uint64_t unix_us, char *out, size_t cap)
{
    SYSTEMTIME st;
    int offset = 0;
    if (!to_local(unix_us, &st, &offset)) {
        snprintf(out, cap, "invalid-time");
        return;
    }
    {
        char sign = offset < 0 ? '-' : '+';
        int abs_off = offset < 0 ? -offset : offset;
        snprintf(out, cap, "%04u-%02u-%02uT%02u:%02u:%02u.%06u%c%02d:%02d",
                 st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                 (unsigned)(unix_us % 1000000u), sign, abs_off / 60, abs_off % 60);
    }
}

void util_session_stamp(uint64_t unix_us, char *out, size_t cap)
{
    SYSTEMTIME st;
    int offset = 0;
    if (!to_local(unix_us, &st, &offset)) {
        snprintf(out, cap, "00000000-000000-000");
        return;
    }
    snprintf(out, cap, "%04u%02u%02u-%02u%02u%02u-%03u",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
             (unsigned)((unix_us / 1000u) % 1000u));
}

void util_sanitize_label(const char *in, char *out, size_t cap)
{
    size_t n = 0;
    if (cap == 0) return;
    if (in) {
        for (; *in && n + 1 < cap; ++in) {
            char c = *in;
            int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                     (c >= '0' && c <= '9') || c == '-' || c == '_';
            out[n++] = ok ? c : '_';
        }
    }
    out[n] = '\0';
}

int util_utf8_to_wide(const char *in, wchar_t *out, int cap_chars)
{
    if (!in || !out || cap_chars <= 0) return 0;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, in, -1, out, cap_chars) <= 0) {
        out[0] = L'\0';
        return 0;
    }
    return 1;
}

int util_wide_to_utf8(const wchar_t *in, char *out, int cap_bytes)
{
    if (!in || !out || cap_bytes <= 0) return 0;
    if (WideCharToMultiByte(CP_UTF8, 0, in, -1, out, cap_bytes, NULL, NULL) <= 0) {
        out[0] = '\0';
        return 0;
    }
    return 1;
}

int util_path_under_root(const wchar_t *root, const wchar_t *path)
{
    wchar_t root_full[MAX_PATH];
    wchar_t path_full[MAX_PATH];
    DWORD rl, pl;

    rl = GetFullPathNameW(root, MAX_PATH, root_full, NULL);
    pl = GetFullPathNameW(path, MAX_PATH, path_full, NULL);
    if (rl == 0 || rl >= MAX_PATH || pl == 0 || pl >= MAX_PATH) return 0;

    /* strip trailing separators */
    while (rl > 3 && (root_full[rl - 1] == L'\\' || root_full[rl - 1] == L'/')) root_full[--rl] = L'\0';
    while (pl > 3 && (path_full[pl - 1] == L'\\' || path_full[pl - 1] == L'/')) path_full[--pl] = L'\0';

    if (pl < rl) return 0;
    if (_wcsnicmp(root_full, path_full, rl) != 0) return 0;
    if (pl == rl) return 1;
    return path_full[rl] == L'\\' || path_full[rl] == L'/';
}

int util_mkdirs(const wchar_t *path)
{
    int rc = SHCreateDirectoryExW(NULL, path, NULL);
    return rc == ERROR_SUCCESS || rc == ERROR_ALREADY_EXISTS || rc == ERROR_FILE_EXISTS;
}

int util_is_elevated(void)
{
    HANDLE token = NULL;
    TOKEN_ELEVATION elevation;
    DWORD size = 0;
    int result = 0;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size)) {
            result = elevation.TokenIsElevated != 0;
        }
        CloseHandle(token);
    }
    return result;
}

int util_parse_hex16(const char *text, unsigned *out)
{
    unsigned value = 0;
    int digits = 0;
    if (!text) return 0;
    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) text += 2;
    for (; *text; ++text) {
        char c = *text;
        unsigned d;
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
        else return 0;
        if (++digits > 4) return 0;
        value = (value << 4) | d;
    }
    if (digits == 0) return 0;
    *out = value;
    return 1;
}
