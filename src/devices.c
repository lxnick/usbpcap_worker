/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * USB device table for usbpcap_worker.
 *
 * Hub walking (IOCTL_USBPCAP_GET_HUB_SYMLINK -> root hub -> per-port
 * connection information -> external hubs) is adapted from USBPcapCMD
 * enum.c, Copyright (c) 2013 Tomasz Moń <desowin@gmail.com>, BSD-2-Clause.
 */
#include "devices.h"

#include <windows.h>
#include <winioctl.h>
#include <setupapi.h>
#include <usbioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "USBPcap.h"
#include "util.h"

typedef struct {
    wchar_t driver[256];
    char name[160];
    char instance_id[200];
} pnp_entry;

typedef struct {
    pnp_entry *items;
    int count;
} pnp_map;

void devices_init(device_table *t)
{
    memset(t, 0, sizeof(*t));
}

void devices_free(device_table *t)
{
    free(t->items);
    memset(t, 0, sizeof(*t));
}

int devices_copy(device_table *dst, const device_table *src)
{
    devices_init(dst);
    *dst = *src;
    dst->items = NULL;
    dst->cap = 0;
    if (src->count) {
        dst->items = (usb_device *)malloc((size_t)src->count * sizeof(usb_device));
        if (!dst->items) { dst->count = 0; return 0; }
        memcpy(dst->items, src->items, (size_t)src->count * sizeof(usb_device));
        dst->cap = src->count;
    }
    return 1;
}

static usb_device *add_device(device_table *t)
{
    if (t->count == t->cap) {
        int nc = t->cap ? t->cap * 2 : 32;
        usb_device *n = (usb_device *)realloc(t->items, (size_t)nc * sizeof(usb_device));
        if (!n) return NULL;
        t->items = n;
        t->cap = nc;
    }
    memset(&t->items[t->count], 0, sizeof(usb_device));
    return &t->items[t->count++];
}

/* ---- PnP names (driver key -> friendly name / instance id) ---- */

static void pnp_load(pnp_map *m)
{
    HDEVINFO set;
    SP_DEVINFO_DATA info;
    DWORD i;
    int cap = 0;

    memset(m, 0, sizeof(*m));
    set = SetupDiGetClassDevsW(NULL, L"USB", NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) return;
    info.cbSize = sizeof(info);
    for (i = 0; SetupDiEnumDeviceInfo(set, i, &info); ++i) {
        pnp_entry e;
        wchar_t wbuf[256];
        memset(&e, 0, sizeof(e));
        if (!SetupDiGetDeviceRegistryPropertyW(set, &info, SPDRP_DRIVER, NULL, (PBYTE)e.driver,
                                               sizeof(e.driver) - sizeof(wchar_t), NULL)) continue;
        if (SetupDiGetDeviceRegistryPropertyW(set, &info, SPDRP_FRIENDLYNAME, NULL, (PBYTE)wbuf,
                                              sizeof(wbuf) - sizeof(wchar_t), NULL) ||
            SetupDiGetDeviceRegistryPropertyW(set, &info, SPDRP_DEVICEDESC, NULL, (PBYTE)wbuf,
                                              sizeof(wbuf) - sizeof(wchar_t), NULL)) {
            wbuf[255] = L'\0';
            util_wide_to_utf8(wbuf, e.name, sizeof(e.name));
        }
        if (SetupDiGetDeviceInstanceIdW(set, &info, wbuf, 255, NULL)) {
            wbuf[255] = L'\0';
            util_wide_to_utf8(wbuf, e.instance_id, sizeof(e.instance_id));
        }
        if (m->count == cap) {
            int nc = cap ? cap * 2 : 64;
            pnp_entry *n = (pnp_entry *)realloc(m->items, (size_t)nc * sizeof(pnp_entry));
            if (!n) break;
            m->items = n;
            cap = nc;
        }
        m->items[m->count++] = e;
    }
    SetupDiDestroyDeviceInfoList(set);
}

static const pnp_entry *pnp_find(const pnp_map *m, const wchar_t *driver)
{
    int i;
    for (i = 0; i < m->count; ++i) {
        if (_wcsicmp(m->items[i].driver, driver) == 0) return &m->items[i];
    }
    return NULL;
}

/* ---- hub IOCTL helpers ---- */

static int get_driver_key(HANDLE hub, ULONG port, wchar_t *out, size_t cap_chars)
{
    USB_NODE_CONNECTION_DRIVERKEY_NAME probe;
    PUSB_NODE_CONNECTION_DRIVERKEY_NAME full;
    DWORD bytes = 0;
    ULONG need;

    memset(&probe, 0, sizeof(probe));
    probe.ConnectionIndex = port;
    if (!DeviceIoControl(hub, IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME, &probe, sizeof(probe),
                         &probe, sizeof(probe), &bytes, NULL)) return 0;
    need = probe.ActualLength;
    if (need <= sizeof(probe) || need > 4096) return 0;
    full = (PUSB_NODE_CONNECTION_DRIVERKEY_NAME)calloc(1, need);
    if (!full) return 0;
    full->ConnectionIndex = port;
    if (!DeviceIoControl(hub, IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME, full, need, full, need, &bytes, NULL)) {
        free(full);
        return 0;
    }
    wcsncpy(out, full->DriverKeyName, cap_chars - 1);
    out[cap_chars - 1] = L'\0';
    free(full);
    return 1;
}

static int get_external_hub_name(HANDLE hub, ULONG port, wchar_t *out, size_t cap_chars)
{
    USB_NODE_CONNECTION_NAME probe;
    PUSB_NODE_CONNECTION_NAME full;
    DWORD bytes = 0;
    ULONG need;

    memset(&probe, 0, sizeof(probe));
    probe.ConnectionIndex = port;
    if (!DeviceIoControl(hub, IOCTL_USB_GET_NODE_CONNECTION_NAME, &probe, sizeof(probe),
                         &probe, sizeof(probe), &bytes, NULL)) return 0;
    need = probe.ActualLength;
    if (need <= sizeof(probe) || need > 4096) return 0;
    full = (PUSB_NODE_CONNECTION_NAME)calloc(1, need);
    if (!full) return 0;
    full->ConnectionIndex = port;
    if (!DeviceIoControl(hub, IOCTL_USB_GET_NODE_CONNECTION_NAME, full, need, full, need, &bytes, NULL)) {
        free(full);
        return 0;
    }
    wcsncpy(out, full->NodeName, cap_chars - 1);
    out[cap_chars - 1] = L'\0';
    free(full);
    return 1;
}

/* Converts a hub name (\??\..., \\.\..., or bare) to an openable path */
static void hub_path(const wchar_t *name, wchar_t *out, size_t cap)
{
    if (wcsncmp(name, L"\\??\\", 4) == 0) _snwprintf(out, cap, L"\\\\.\\%ls", name + 4);
    else if (name[0] == L'\\') _snwprintf(out, cap, L"%ls", name);
    else _snwprintf(out, cap, L"\\\\.\\%ls", name);
    out[cap - 1] = L'\0';
}

static void walk_hub(device_table *t, const pnp_map *pnp, int root_index, const wchar_t *hub_name,
                     const unsigned *parent_path, int depth)
{
    wchar_t path[512];
    HANDLE hub;
    USB_NODE_INFORMATION node;
    DWORD bytes = 0;
    ULONG port, ports;

    if (depth >= DEV_MAX_DEPTH) return;
    hub_path(hub_name, path, sizeof(path) / sizeof(path[0]));
    hub = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hub == INVALID_HANDLE_VALUE) return;

    memset(&node, 0, sizeof(node));
    if (!DeviceIoControl(hub, IOCTL_USB_GET_NODE_INFORMATION, &node, sizeof(node), &node, sizeof(node), &bytes, NULL)) {
        CloseHandle(hub);
        return;
    }
    ports = node.u.HubInformation.HubDescriptor.bNumberOfPorts;

    for (port = 1; port <= ports; ++port) {
        /* USB_NODE_CONNECTION_INFORMATION_EX has a trailing pipe array; give room */
        unsigned char buf[sizeof(USB_NODE_CONNECTION_INFORMATION_EX) + 32 * sizeof(USB_PIPE_INFO)];
        PUSB_NODE_CONNECTION_INFORMATION_EX ci = (PUSB_NODE_CONNECTION_INFORMATION_EX)buf;
        usb_device *d;
        wchar_t key[256];
        int i;

        memset(buf, 0, sizeof(buf));
        ci->ConnectionIndex = port;
        if (!DeviceIoControl(hub, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, ci, sizeof(buf), ci, sizeof(buf), &bytes, NULL)) {
            continue;
        }
        if (ci->ConnectionStatus != DeviceConnected) continue;

        d = add_device(t);
        if (!d) break;
        d->hub = root_index;
        d->address = ci->DeviceAddress;
        d->vid = ci->DeviceDescriptor.idVendor;
        d->pid = ci->DeviceDescriptor.idProduct;
        d->bcd_device = ci->DeviceDescriptor.bcdDevice;
        d->device_class = ci->DeviceDescriptor.bDeviceClass;
        d->speed = ci->Speed;
        d->is_hub = ci->DeviceIsHub ? 1 : 0;
        for (i = 0; i < depth; ++i) d->port_path[i] = parent_path[i];
        d->port_path[depth] = port;
        d->depth = depth + 1;
        if (get_driver_key(hub, port, key, sizeof(key) / sizeof(key[0]))) {
            const pnp_entry *e = pnp_find(pnp, key);
            if (e) {
                snprintf(d->name, sizeof(d->name), "%s", e->name);
                snprintf(d->instance_id, sizeof(d->instance_id), "%s", e->instance_id);
            }
        }

        if (ci->DeviceIsHub) {
            wchar_t ext[512];
            unsigned my_path[DEV_MAX_DEPTH];
            int my_depth = d->depth;
            memcpy(my_path, d->port_path, sizeof(my_path));
            /* d may move when the table grows: do not use it after this point */
            if (get_external_hub_name(hub, port, ext, sizeof(ext) / sizeof(ext[0]))) {
                walk_hub(t, pnp, root_index, ext, my_path, my_depth);
            }
        }
    }
    CloseHandle(hub);
}

static int get_root_hub_symlink(int index, wchar_t *out, size_t cap_chars)
{
    char name[32];
    HANDLE h;
    DWORD bytes = 0;
    int ok;

    snprintf(name, sizeof(name), "\\\\.\\USBPcap%d", index);
    /* access 0: unprivileged handle, does not take the exclusive capture slot */
    h = CreateFileA(name, 0, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    memset(out, 0, cap_chars * sizeof(wchar_t));
    ok = DeviceIoControl(h, IOCTL_USBPCAP_GET_HUB_SYMLINK, NULL, 0, out,
                         (DWORD)((cap_chars - 1) * sizeof(wchar_t)), &bytes, NULL);
    CloseHandle(h);
    return ok && bytes > 0 ? 1 : 0;
}

int devices_enumerate(device_table *t)
{
    pnp_map pnp;
    int i;

    devices_free(t);
    pnp_load(&pnp);
    for (i = 1; i <= DEV_MAX_HUBS; ++i) {
        wchar_t symlink[512];
        int rc = get_root_hub_symlink(i, symlink, sizeof(symlink) / sizeof(symlink[0]));
        if (rc < 0) continue;
        if (t->hub_count < DEV_MAX_HUBS) t->hubs[t->hub_count++] = i;
        if (rc == 1) walk_hub(t, &pnp, i, symlink, NULL, 0);
    }
    free(pnp.items);
    return 1;
}

void devices_fill_dry_run(device_table *t)
{
    usb_device *d;
    devices_free(t);
    t->dry_run = 1;
    t->hubs[0] = 1;
    t->hub_count = 1;

    d = add_device(t);
    if (d) {
        d->hub = 1; d->address = 6; d->vid = 0x1234; d->pid = 0x5678; d->bcd_device = 0x0100;
        d->speed = 1; d->port_path[0] = 2; d->depth = 1;
        snprintf(d->name, sizeof(d->name), "Dry-run HID mouse");
        snprintf(d->instance_id, sizeof(d->instance_id), "DRYRUN\\VID_1234&PID_5678\\1");
    }
    d = add_device(t);
    if (d) {
        d->hub = 1; d->address = 3; d->vid = 0x1234; d->pid = 0x0003; d->bcd_device = 0x0100;
        d->speed = 1; d->port_path[0] = 1; d->depth = 1;
        snprintf(d->name, sizeof(d->name), "Dry-run HID keyboard");
        snprintf(d->instance_id, sizeof(d->instance_id), "DRYRUN\\VID_1234&PID_0003\\1");
    }
}

void devices_port_path_str(const usb_device *d, char *out, size_t cap)
{
    size_t n = 0;
    int i;
    out[0] = '\0';
    for (i = 0; i < d->depth && n + 1 < cap; ++i) {
        int w = snprintf(out + n, cap - n, i ? "-%u" : "%u", d->port_path[i]);
        if (w < 0) break;
        n += (size_t)w;
    }
}

const char *devices_speed_str(unsigned speed)
{
    switch (speed) {
    case 0: return "low";
    case 1: return "full";
    case 2: return "high";
    case 3: return "super";
    default: return "unknown";
    }
}

void devices_write_json(jw *w, const char *key, const usb_device *d)
{
    char tmp[64];
    jw_obj_begin(w, key);
    jw_int(w, "hub", d->hub);
    snprintf(tmp, sizeof(tmp), "\\\\.\\USBPcap%d", d->hub);
    jw_str(w, "interface", tmp);
    jw_int(w, "address", d->address);
    snprintf(tmp, sizeof(tmp), "%04X", d->vid);
    jw_str(w, "vid", tmp);
    snprintf(tmp, sizeof(tmp), "%04X", d->pid);
    jw_str(w, "pid", tmp);
    snprintf(tmp, sizeof(tmp), "%04X", d->bcd_device);
    jw_str(w, "bcd_device", tmp);
    jw_int(w, "device_class", d->device_class);
    jw_str(w, "speed", devices_speed_str(d->speed));
    jw_bool(w, "is_hub", d->is_hub);
    devices_port_path_str(d, tmp, sizeof(tmp));
    jw_str(w, "port_path", tmp);
    jw_str(w, "name", d->name);
    jw_str(w, "instance_id", d->instance_id);
    jw_obj_end(w);
}
