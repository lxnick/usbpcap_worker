/* SPDX-License-Identifier: BSD-2-Clause */
/* One capture per root hub (\\.\USBPcapN). The driver allows exactly one
 * capture handle per root hub, so every target on the same hub shares it. */
#ifndef USBPCAP_WORKER_CAPTURE_H
#define USBPCAP_WORKER_CAPTURE_H

#include <windows.h>
#include <stdint.h>

#include "USBPcap.h"
#include "pcapio.h"
#include "ring.h"

typedef struct {
    int hub;
    int dry_run;
    HANDLE handle;           /* driver handle (overlapped) */
    HANDLE thread;
    HANDLE stop_event;
    CRITICAL_SECTION lock;   /* filter, seen_addr, errors */
    USBPCAP_ADDRESS_FILTER filter;
    unsigned char seen_addr[128];
    uint32_t snaplen;
    uint32_t kernel_buffer;
    ring r;
    pcap_stream ps;
    uint64_t opened_us;
    volatile LONG reader_alive;
    char last_error[160];
    unsigned long last_win32_error;
    uint64_t dry_irp;
} hub_capture;

/* Opens \\.\USBPcap<hub>, configures snaplen/kernel buffer, starts filtering
 * with `filter` and starts the reader thread. */
int capture_open(hub_capture *c, int hub, const USBPCAP_ADDRESS_FILTER *filter, uint32_t snaplen,
                 uint32_t kernel_buffer, size_t ring_bytes, unsigned retain_s, int dry_run,
                 char *err, size_t errcap, unsigned long *win32_error);
/* Re-issues IOCTL_USBPCAP_START_FILTERING (the driver replaces its filter). */
int capture_set_filter(hub_capture *c, const USBPCAP_ADDRESS_FILTER *filter, unsigned long *win32_error);
/* Copies addresses seen in the stream into out[128] (OR-ed). */
void capture_get_seen(hub_capture *c, unsigned char *out);
/* Stops filtering, stops the reader and frees the ring. */
void capture_close(hub_capture *c);

void filter_set(USBPCAP_ADDRESS_FILTER *f, unsigned addr);
int filter_is_set(const USBPCAP_ADDRESS_FILTER *f, unsigned addr);

#endif
