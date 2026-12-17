/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef USBPCAP_WORKER_UTIL_H
#define USBPCAP_WORKER_UTIL_H

#include <windows.h>
#include <stddef.h>
#include <stdint.h>

/* Current system time as microseconds since 1970-01-01 UTC (same clock as
 * USBPcap pcap timestamps). */
uint64_t util_now_unix_us(void);

/* 2026-12-17T14:05:01.123456+08:00 */
void util_unix_us_to_iso_local(uint64_t unix_us, char *out, size_t cap);

/* 20261217-140501-123 (local time), used in session ids */
void util_session_stamp(uint64_t unix_us, char *out, size_t cap);

/* Keep [A-Za-z0-9_-], replace everything else with '_', truncate. */
void util_sanitize_label(const char *in, char *out, size_t cap);

/* UTF-8 <-> UTF-16. Return 1 on success. */
int util_utf8_to_wide(const char *in, wchar_t *out, int cap_chars);
int util_wide_to_utf8(const wchar_t *in, char *out, int cap_bytes);

/* Returns 1 when `path` (after canonicalisation) is `root` or inside it. */
int util_path_under_root(const wchar_t *root, const wchar_t *path);

/* Create a directory tree (absolute path). Returns 1 on success. */
int util_mkdirs(const wchar_t *path);

/* Returns 1 when the current process token is elevated. */
int util_is_elevated(void);

/* Parse 1..4 hex digits ("046D", "0x046d"). Returns 1 on success. */
int util_parse_hex16(const char *text, unsigned *out);

#endif
