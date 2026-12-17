/* SPDX-License-Identifier: BSD-2-Clause */
#include "capture.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

#define READ_BUFFER_SIZE (1024u * 1024u)

void filter_set(USBPCAP_ADDRESS_FILTER *f, unsigned addr)
{
    if (addr <= 127) f->addresses[addr / 32] |= (UINT32)1u << (addr % 32);
}

int filter_is_set(const USBPCAP_ADDRESS_FILTER *f, unsigned addr)
{
    if (addr > 127) return 0;
    return (f->addresses[addr / 32] >> (addr % 32)) & 1u;
}

static void set_error(hub_capture *c, const char *msg, unsigned long win32)
{
    EnterCriticalSection(&c->lock);
    snprintf(c->last_error, sizeof(c->last_error), "%s", msg);
    c->last_win32_error = win32;
    LeaveCriticalSection(&c->lock);
}

static void on_record(void *ctx, const unsigned char *rec, uint32_t len)
{
    hub_capture *c = (hub_capture *)ctx;
    uint16_t addr = 0xFFFF;
    if (pcap_rec_device(rec, len, &addr) && addr <= 127 && !c->seen_addr[addr]) {
        EnterCriticalSection(&c->lock);
        c->seen_addr[addr] = 1;
        LeaveCriticalSection(&c->lock);
    }
    ring_push(&c->r, rec, len, pcap_rec_ts_us(rec), addr);
}

static int ioctl_sync(HANDLE h, DWORD code, void *in, DWORD in_len, unsigned long *win32_error)
{
    OVERLAPPED ov;
    DWORD bytes = 0;
    int ok;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent) { *win32_error = GetLastError(); return 0; }
    ok = DeviceIoControl(h, code, in, in_len, NULL, 0, &bytes, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) ok = GetOverlappedResult(h, &ov, &bytes, TRUE);
    if (!ok) *win32_error = GetLastError();
    CloseHandle(ov.hEvent);
    return ok;
}

static DWORD WINAPI reader_thread(LPVOID param)
{
    hub_capture *c = (hub_capture *)param;
    unsigned char *buf = (unsigned char *)malloc(READ_BUFFER_SIZE);
    OVERLAPPED ov;
    HANDLE waits[2];

    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!buf || !ov.hEvent) {
        set_error(c, "reader initialisation failed", GetLastError());
        free(buf);
        if (ov.hEvent) CloseHandle(ov.hEvent);
        InterlockedExchange(&c->reader_alive, 0);
        return 1;
    }
    waits[0] = ov.hEvent;
    waits[1] = c->stop_event;

    for (;;) {
        DWORD got = 0;
        BOOL ok;
        ResetEvent(ov.hEvent);
        ok = ReadFile(c->handle, buf, READ_BUFFER_SIZE, NULL, &ov);
        if (!ok && GetLastError() != ERROR_IO_PENDING) {
            set_error(c, "ReadFile on capture handle failed", GetLastError());
            break;
        }
        if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0) {
            CancelIoEx(c->handle, &ov);
            GetOverlappedResult(c->handle, &ov, &got, TRUE);
            break;
        }
        if (!GetOverlappedResult(c->handle, &ov, &got, FALSE)) {
            set_error(c, "capture read completed with error", GetLastError());
            break;
        }
        if (got && !ps_feed(&c->ps, buf, got, on_record, c)) {
            set_error(c, c->ps.errmsg, ERROR_INVALID_DATA);
            break;
        }
    }
    CloseHandle(ov.hEvent);
    free(buf);
    InterlockedExchange(&c->reader_alive, 0);
    return 0;
}

/* --dry-run: synthesise a USBPcap pcap stream honouring the address filter */
static void dry_emit(hub_capture *c, unsigned addr)
{
    unsigned char rec[PCAP_REC_HDR_LEN + 27 + 8];
    uint64_t now = util_now_unix_us();
    uint32_t v;
    uint64_t irp = ++c->dry_irp;
    unsigned char *h = rec + PCAP_REC_HDR_LEN;
    int i;

    memset(rec, 0, sizeof(rec));
    v = (uint32_t)(now / 1000000u); memcpy(rec + 0, &v, 4);
    v = (uint32_t)(now % 1000000u); memcpy(rec + 4, &v, 4);
    v = 27 + 8; memcpy(rec + 8, &v, 4); memcpy(rec + 12, &v, 4);
    h[0] = 27; h[1] = 0;                       /* headerLen */
    memcpy(h + 2, &irp, 8);                    /* irpId */
    /* status (4) = 0 */
    h[14] = 0x09; h[15] = 0x00;                /* URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER */
    h[16] = 0x01;                              /* PDO -> FDO */
    h[17] = (unsigned char)c->hub; h[18] = 0;  /* bus */
    h[19] = (unsigned char)addr; h[20] = 0;    /* device */
    h[21] = 0x81;                              /* endpoint 1 IN */
    h[22] = 1;                                 /* interrupt */
    v = 8; memcpy(h + 23, &v, 4);              /* dataLength */
    for (i = 0; i < 8; ++i) h[27 + i] = (unsigned char)(addr + i);
    ps_feed(&c->ps, rec, sizeof(rec), on_record, c);
}

static DWORD WINAPI dry_thread(LPVOID param)
{
    hub_capture *c = (hub_capture *)param;
    unsigned char ghdr[PCAP_GLOBAL_HDR_LEN];
    static const unsigned dry_addrs[] = { 3, 6 };

    pcap_make_global_header(ghdr, c->snaplen);
    ps_feed(&c->ps, ghdr, sizeof(ghdr), on_record, c);
    while (WaitForSingleObject(c->stop_event, 1) == WAIT_TIMEOUT) {
        size_t i;
        USBPCAP_ADDRESS_FILTER f;
        EnterCriticalSection(&c->lock);
        f = c->filter;
        LeaveCriticalSection(&c->lock);
        for (i = 0; i < sizeof(dry_addrs) / sizeof(dry_addrs[0]); ++i) {
            if (f.filterAll || filter_is_set(&f, dry_addrs[i])) dry_emit(c, dry_addrs[i]);
        }
    }
    InterlockedExchange(&c->reader_alive, 0);
    return 0;
}

int capture_open(hub_capture *c, int hub, const USBPCAP_ADDRESS_FILTER *filter, uint32_t snaplen,
                 uint32_t kernel_buffer, size_t ring_bytes, unsigned retain_s, int dry_run,
                 char *err, size_t errcap, unsigned long *win32_error)
{
    memset(c, 0, sizeof(*c));
    c->hub = hub;
    c->dry_run = dry_run;
    c->handle = INVALID_HANDLE_VALUE;
    c->filter = *filter;
    c->snaplen = snaplen;
    c->kernel_buffer = kernel_buffer;
    *win32_error = 0;
    InitializeCriticalSection(&c->lock);
    ring_init(&c->r, ring_bytes, retain_s);
    ps_init(&c->ps);
    c->stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!c->stop_event) {
        *win32_error = GetLastError();
        snprintf(err, errcap, "CreateEvent failed");
        goto fail;
    }

    if (!dry_run) {
        char name[32];
        USBPCAP_IOCTL_SIZE sz;
        USBPCAP_ADDRESS_FILTER f = *filter;

        snprintf(name, sizeof(name), "\\\\.\\USBPcap%d", hub);
        c->handle = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (c->handle == INVALID_HANDLE_VALUE) {
            *win32_error = GetLastError();
            if (*win32_error == ERROR_ACCESS_DENIED || *win32_error == ERROR_SHARING_VIOLATION)
                snprintf(err, errcap, "cannot open %s for capture: another program (Wireshark, USBPcapCMD) is capturing this root hub, or the worker is not elevated", name);
            else
                snprintf(err, errcap, "cannot open %s", name);
            goto fail;
        }
        sz.size = snaplen;
        if (!ioctl_sync(c->handle, IOCTL_USBPCAP_SET_SNAPLEN_SIZE, &sz, sizeof(sz), win32_error)) {
            snprintf(err, errcap, "IOCTL_USBPCAP_SET_SNAPLEN_SIZE failed");
            goto fail;
        }
        sz.size = kernel_buffer;
        if (!ioctl_sync(c->handle, IOCTL_USBPCAP_SETUP_BUFFER, &sz, sizeof(sz), win32_error)) {
            snprintf(err, errcap, "IOCTL_USBPCAP_SETUP_BUFFER failed");
            goto fail;
        }
        if (!ioctl_sync(c->handle, IOCTL_USBPCAP_START_FILTERING, &f, sizeof(f), win32_error)) {
            snprintf(err, errcap, "IOCTL_USBPCAP_START_FILTERING failed");
            goto fail;
        }
    }

    c->opened_us = util_now_unix_us();
    InterlockedExchange(&c->reader_alive, 1);
    c->thread = CreateThread(NULL, 0, dry_run ? dry_thread : reader_thread, c, 0, NULL);
    if (!c->thread) {
        InterlockedExchange(&c->reader_alive, 0);
        *win32_error = GetLastError();
        snprintf(err, errcap, "CreateThread failed");
        goto fail;
    }
    return 1;

fail:
    if (c->handle != INVALID_HANDLE_VALUE) CloseHandle(c->handle);
    c->handle = INVALID_HANDLE_VALUE;
    if (c->stop_event) CloseHandle(c->stop_event);
    c->stop_event = NULL;
    ring_destroy(&c->r);
    ps_free(&c->ps);
    DeleteCriticalSection(&c->lock);
    return 0;
}

int capture_set_filter(hub_capture *c, const USBPCAP_ADDRESS_FILTER *filter, unsigned long *win32_error)
{
    USBPCAP_ADDRESS_FILTER f = *filter;
    *win32_error = 0;
    if (!c->dry_run) {
        if (!ioctl_sync(c->handle, IOCTL_USBPCAP_START_FILTERING, &f, sizeof(f), win32_error)) return 0;
    }
    EnterCriticalSection(&c->lock);
    c->filter = *filter;
    LeaveCriticalSection(&c->lock);
    return 1;
}

void capture_get_seen(hub_capture *c, unsigned char *out)
{
    int i;
    EnterCriticalSection(&c->lock);
    for (i = 0; i < 128; ++i) if (c->seen_addr[i]) out[i] = 1;
    LeaveCriticalSection(&c->lock);
}

void capture_close(hub_capture *c)
{
    unsigned long ignored = 0;
    if (!c->dry_run && c->handle != INVALID_HANDLE_VALUE) {
        ioctl_sync(c->handle, IOCTL_USBPCAP_STOP_FILTERING, NULL, 0, &ignored);
    }
    if (c->stop_event) SetEvent(c->stop_event);
    if (c->thread) {
        WaitForSingleObject(c->thread, 5000);
        CloseHandle(c->thread);
    }
    if (c->handle != INVALID_HANDLE_VALUE) CloseHandle(c->handle);
    if (c->stop_event) CloseHandle(c->stop_event);
    ring_destroy(&c->r);
    ps_free(&c->ps);
    DeleteCriticalSection(&c->lock);
    memset(c, 0, sizeof(*c));
    c->handle = INVALID_HANDLE_VALUE;
}
