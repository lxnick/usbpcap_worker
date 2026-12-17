/* SPDX-License-Identifier: BSD-2-Clause */
/* Native summary of a DLT_USBPCAP capture: per-endpoint counters, decoded
 * control requests and pipe events. Payload bytes are never emitted except
 * control-transfer data when explicitly requested (interrupt/bulk/isoch
 * payloads may contain keystrokes and are never returned). */
#ifndef USBPCAP_WORKER_PCAPSUM_H
#define USBPCAP_WORKER_PCAPSUM_H

#include <windows.h>
#include <stdint.h>

#include "json.h"

#define PCAPSUM_DEFAULT_EVENTS 200
#define PCAPSUM_MAX_EVENTS     2000
#define PCAPSUM_CONTROL_DATA_MAX 64   /* bytes of control data shown */

typedef struct {
    unsigned max_events;        /* per event list; 1..PCAPSUM_MAX_EVENTS */
    int include_control_data;   /* hex of control OUT/IN data (capped) */
    int address;                /* only this device address; -1 = all */
} pcapsum_opts;

void pcapsum_opts_default(pcapsum_opts *o);

/* Summarises `pcap_path`. When a session.json sits next to it, times are
 * relative to the session start and its marks are included; otherwise
 * relative to the first record. On success writes one object under `key`
 * and returns 1; on failure writes nothing and returns 0 with err set. */
int pcapsum_write(jw *w, const char *key, const wchar_t *pcap_path, const pcapsum_opts *o,
                  char *err, size_t errcap);

/* Names used in the summary (exposed for unit tests). */
const char *pcapsum_request_name(unsigned bmRequestType, unsigned bRequest);
const char *pcapsum_urb_function_name(unsigned function);

#endif
