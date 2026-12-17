/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef USBPCAP_WORKER_DEVICES_H
#define USBPCAP_WORKER_DEVICES_H

#include "json.h"

#define DEV_MAX_HUBS   64
#define DEV_MAX_DEPTH  8

typedef struct {
    int hub;                 /* N of \\.\USBPcapN */
    unsigned address;        /* USB device address on that root hub */
    unsigned vid, pid, bcd_device;
    unsigned device_class;
    unsigned speed;          /* 0 low, 1 full, 2 high, 3 super, 0xFF unknown */
    int is_hub;
    unsigned port_path[DEV_MAX_DEPTH];
    int depth;
    char name[160];          /* UTF-8 PnP friendly name / description */
    char instance_id[200];   /* UTF-8 PnP instance id */
} usb_device;

typedef struct {
    usb_device *items;
    int count;
    int cap;
    int hubs[DEV_MAX_HUBS];  /* existing USBPcapN numbers */
    int hub_count;
    int dry_run;
} device_table;

void devices_init(device_table *t);
void devices_free(device_table *t);
/* Enumerates \\.\USBPcap1..64 and every device below each root hub.
 * Does not need administrator rights and sends no USB requests to devices
 * (hub driver cached data only). Returns 1 on success (0 hubs is success). */
int devices_enumerate(device_table *t);
/* Fixed synthetic table used by --dry-run. */
void devices_fill_dry_run(device_table *t);
int devices_copy(device_table *dst, const device_table *src);

void devices_port_path_str(const usb_device *d, char *out, size_t cap);
const char *devices_speed_str(unsigned speed);
/* Write one device as a JSON object (key may be NULL inside arrays). */
void devices_write_json(jw *w, const char *key, const usb_device *d);

#endif
