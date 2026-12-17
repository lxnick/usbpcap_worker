/* SPDX-License-Identifier: BSD-2-Clause */
#include "pcapio.h"

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t rd32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24);
}

void ps_init(pcap_stream *ps)
{
    memset(ps, 0, sizeof(*ps));
}

void ps_free(pcap_stream *ps)
{
    free(ps->buf);
    memset(ps, 0, sizeof(*ps));
}

static int ps_error(pcap_stream *ps, const char *msg)
{
    ps->error = 1;
    snprintf(ps->errmsg, sizeof(ps->errmsg), "%s", msg);
    return 0;
}

int ps_feed(pcap_stream *ps, const unsigned char *data, size_t n, pcap_record_cb cb, void *ctx)
{
    size_t pos = 0;

    if (ps->error) return 0;
    if (n) {
        if (ps->len + n > ps->cap) {
            size_t nc = ps->cap ? ps->cap : 65536;
            unsigned char *nb;
            while (nc < ps->len + n) nc *= 2;
            nb = (unsigned char *)realloc(ps->buf, nc);
            if (!nb) return ps_error(ps, "out of memory");
            ps->buf = nb;
            ps->cap = nc;
        }
        memcpy(ps->buf + ps->len, data, n);
        ps->len += n;
    }

    if (!ps->have_header) {
        if (ps->len < PCAP_GLOBAL_HDR_LEN) return 1;
        if (rd32(ps->buf) != PCAP_MAGIC_US) return ps_error(ps, "bad pcap magic");
        ps->snaplen = rd32(ps->buf + 16);
        ps->network = rd32(ps->buf + 20);
        if (ps->network != PCAP_DLT_USBPCAP) return ps_error(ps, "unexpected link type (not DLT_USBPCAP)");
        ps->have_header = 1;
        pos = PCAP_GLOBAL_HDR_LEN;
    }

    for (;;) {
        uint32_t incl;
        if (ps->len - pos < PCAP_REC_HDR_LEN) break;
        incl = rd32(ps->buf + pos + 8);
        if (incl > PCAP_MAX_RECORD) return ps_error(ps, "record length out of range");
        if (ps->len - pos < PCAP_REC_HDR_LEN + incl) break;
        if (cb) cb(ctx, ps->buf + pos, PCAP_REC_HDR_LEN + incl);
        ps->records++;
        pos += PCAP_REC_HDR_LEN + incl;
    }
    if (pos) {
        memmove(ps->buf, ps->buf + pos, ps->len - pos);
        ps->len -= pos;
    }
    return 1;
}

uint64_t pcap_rec_ts_us(const unsigned char *rec)
{
    return (uint64_t)rd32(rec) * 1000000ULL + rd32(rec + 4);
}

int pcap_rec_device(const unsigned char *rec, uint32_t len, uint16_t *addr)
{
    if (len < USBPCAP_DEVICE_OFFSET + 2) return 0;
    *addr = (uint16_t)(rec[USBPCAP_DEVICE_OFFSET] | (rec[USBPCAP_DEVICE_OFFSET + 1] << 8));
    return 1;
}

void pcap_make_global_header(unsigned char out[PCAP_GLOBAL_HDR_LEN], uint32_t snaplen)
{
    memset(out, 0, PCAP_GLOBAL_HDR_LEN);
    wr32(out, PCAP_MAGIC_US);
    out[4] = 2; out[5] = 0;  /* version 2.4 */
    out[6] = 4; out[7] = 0;
    wr32(out + 16, snaplen);
    wr32(out + 20, PCAP_DLT_USBPCAP);
}

static int write_all(HANDLE h, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;
    while (len) {
        DWORD chunk = len > 0x40000000u ? 0x40000000u : (DWORD)len;
        DWORD written = 0;
        if (!WriteFile(h, p, chunk, &written, NULL) || written == 0) return 0;
        p += written;
        len -= written;
    }
    return 1;
}

int pcap_write_file(const wchar_t *path, uint32_t snaplen, const ring_entry *entries, size_t count,
                    unsigned long *win32_error)
{
    unsigned char hdr[PCAP_GLOBAL_HDR_LEN];
    HANDLE h;
    size_t i;
    int ok = 1;

    *win32_error = 0;
    /* CREATE_NEW: never overwrite existing evidence */
    h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        *win32_error = GetLastError();
        return 0;
    }
    pcap_make_global_header(hdr, snaplen);
    if (!write_all(h, hdr, sizeof(hdr))) ok = 0;
    for (i = 0; ok && i < count; ++i) {
        if (!write_all(h, entries[i].rec, entries[i].len)) ok = 0;
    }
    if (!ok) *win32_error = GetLastError();
    if (!FlushFileBuffers(h) && ok) { ok = 0; *win32_error = GetLastError(); }
    CloseHandle(h);
    return ok;
}
