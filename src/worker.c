/* SPDX-License-Identifier: BSD-2-Clause */
#include "worker.h"

#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "capture.h"
#include "devices.h"
#include "json.h"
#include "util.h"

#define MAX_TARGETS      16
#define MAX_SESSIONS     16
#define MAX_REQUEST      (1024 * 1024)
#define MAX_LABEL        48
#define MAX_MARK_TEXT    200

#define ST_COMPLETED "COMPLETED"
#define ST_FAILED    "FAILED"
#define ST_NOT_FOUND "NOT_FOUND"

typedef struct {
    int in_use;
    int id;
    unsigned vid, pid;
    int hub;
    unsigned current_addr;      /* 0 = not present right now */
    unsigned char addrs[128];   /* every address attributed to this target */
    int follow_replug;
    uint64_t armed_us;
    int session_refs;
    char name[160];
} target_t;

typedef struct {
    uint64_t ts_us;
    int64_t qpc;
    char text[MAX_MARK_TEXT + 1];
} mark_t;

typedef struct {
    int in_use;
    int stopping;
    char id[96];
    char label[MAX_LABEL + 1];
    uint64_t start_us;
    int64_t start_qpc;
    uint32_t pre_roll_ms;
    int target_ids[MAX_TARGETS];
    int target_count;
    mark_t *marks;
    int mark_count;
    int mark_cap;
} session_t;

static struct {
    worker_config cfg;
    CRITICAL_SECTION lock;
    device_table devs;
    hub_capture *hubs[DEV_MAX_HUBS + 1];
    target_t targets[MAX_TARGETS];
    int next_target_id;
    session_t sessions[MAX_SESSIONS];
    volatile LONG running;
    volatile LONG active_conns;
    HANDLE stop_event;
    LARGE_INTEGER qpc_freq;
    uint64_t started_us;
    char started_iso[48];
} g;

/* ------------------------------------------------------------------ */
/* response context                                                    */

typedef struct {
    const char *status;
    const char *error_code;
    char message[512];
    unsigned long win32_error;
    int shutdown;
} resp_t;

static void ok_msg(resp_t *r, const char *fmt, const char *arg)
{
    r->status = ST_COMPLETED;
    snprintf(r->message, sizeof(r->message), fmt, arg ? arg : "");
}

static void fail_msg(resp_t *r, const char *status, const char *code, const char *msg)
{
    r->status = status;
    r->error_code = code;
    snprintf(r->message, sizeof(r->message), "%s", msg);
}

static int64_t qpc_now(void)
{
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return t.QuadPart;
}

/* ------------------------------------------------------------------ */
/* helpers (call with g.lock held)                                     */

static target_t *find_target(int id)
{
    int i;
    for (i = 0; i < MAX_TARGETS; ++i) if (g.targets[i].in_use && g.targets[i].id == id) return &g.targets[i];
    return NULL;
}

static session_t *find_session(const char *id)
{
    int i;
    if (!id) return NULL;
    for (i = 0; i < MAX_SESSIONS; ++i) if (g.sessions[i].in_use && strcmp(g.sessions[i].id, id) == 0) return &g.sessions[i];
    return NULL;
}

static int armed_count(void)
{
    int i, n = 0;
    for (i = 0; i < MAX_TARGETS; ++i) if (g.targets[i].in_use) n++;
    return n;
}

static void compute_hub_filter(int hub, USBPCAP_ADDRESS_FILTER *f, int *any)
{
    int i, a, follow = 0;
    memset(f, 0, sizeof(*f));
    *any = 0;
    for (i = 0; i < MAX_TARGETS; ++i) {
        target_t *t = &g.targets[i];
        if (!t->in_use || t->hub != hub) continue;
        *any = 1;
        for (a = 1; a < 128; ++a) if (t->addrs[a]) filter_set(f, (unsigned)a);
        if (t->follow_replug) follow = 1;
    }
    if (follow) {
        /* bit 0: driver adds newly connected devices by itself. Re-issuing the
         * filter overwrites those driver-added bits, so keep every address that
         * already showed up in the stream. */
        unsigned char seen[128];
        memset(seen, 0, sizeof(seen));
        filter_set(f, 0);
        if (g.hubs[hub]) capture_get_seen(g.hubs[hub], seen);
        for (a = 1; a < 128; ++a) if (seen[a]) filter_set(f, (unsigned)a);
    }
}

/* Applies the filter for `hub`; closes the hub capture if no targets remain. */
static int apply_hub_filter(int hub, unsigned long *win32)
{
    USBPCAP_ADDRESS_FILTER f;
    int any;
    *win32 = 0;
    compute_hub_filter(hub, &f, &any);
    if (!g.hubs[hub]) return 1;
    if (!any) {
        capture_close(g.hubs[hub]);
        free(g.hubs[hub]);
        g.hubs[hub] = NULL;
        return 1;
    }
    return capture_set_filter(g.hubs[hub], &f, win32);
}

static void write_target(jw *w, const char *key, const target_t *t)
{
    char tmp[32];
    int a;

    jw_obj_begin(w, key);
    jw_int(w, "target_id", t->id);
    snprintf(tmp, sizeof(tmp), "%04X", t->vid);
    jw_str(w, "vid", tmp);
    snprintf(tmp, sizeof(tmp), "%04X", t->pid);
    jw_str(w, "pid", tmp);
    jw_int(w, "hub", t->hub);
    snprintf(tmp, sizeof(tmp), "\\\\.\\USBPcap%d", t->hub);
    jw_str(w, "interface", tmp);
    jw_bool(w, "present", t->current_addr != 0);
    if (t->current_addr) jw_int(w, "address", t->current_addr);
    else jw_null(w, "address");
    jw_arr_begin(w, "address_history");
    for (a = 1; a < 128; ++a) if (t->addrs[a]) jw_int(w, NULL, a);
    jw_arr_end(w);
    jw_bool(w, "follow_replug", t->follow_replug);
    jw_str(w, "name", t->name);
    jw_int(w, "session_refs", t->session_refs);
    jw_obj_end(w);
}

static void refresh_devices_locked_swap(device_table *fresh)
{
    devices_free(&g.devs);
    g.devs = *fresh;
    memset(fresh, 0, sizeof(*fresh));
}

/* Called with g.lock held after a device table refresh. */
static void update_targets_from_devices(void)
{
    int i, j;
    for (i = 0; i < MAX_TARGETS; ++i) {
        target_t *t = &g.targets[i];
        const usb_device *match = NULL;
        int matches = 0;
        if (!t->in_use) continue;
        for (j = 0; j < g.devs.count; ++j) {
            const usb_device *d = &g.devs.items[j];
            if (d->is_hub || d->hub != t->hub || d->vid != t->vid || d->pid != t->pid) continue;
            /* prefer the device that still has a known address */
            if (d->address < 128 && t->addrs[d->address]) { match = d; matches = 1; break; }
            match = d;
            matches++;
        }
        if (matches == 1 && match) {
            if (match->address < 128 && !t->addrs[match->address]) {
                unsigned long w32;
                t->addrs[match->address] = 1;
                t->current_addr = match->address;
                apply_hub_filter(t->hub, &w32);
            } else {
                t->current_addr = match->address;
            }
        } else if (matches == 0) {
            t->current_addr = 0;
        }
    }
}

/* ------------------------------------------------------------------ */
/* command handlers                                                     */

static void cmd_status(const json_value *req, jw *w, resp_t *r)
{
    int i;
    char tmp[MAX_PATH * 3];
    (void)req;
    EnterCriticalSection(&g.lock);
    jw_obj_begin(w, "worker");
    jw_str(w, "pipe", g.cfg.pipe_name);
    jw_bool(w, "dry_run", g.cfg.dry_run);
    jw_bool(w, "elevated", util_is_elevated());
    util_wide_to_utf8(g.cfg.output_root, tmp, sizeof(tmp));
    jw_str(w, "output_root", tmp);
    jw_str(w, "started", g.started_iso);
    jw_uint(w, "snaplen", g.cfg.snaplen);
    jw_uint(w, "kernel_buffer_bytes", g.cfg.kernel_buffer);
    jw_uint(w, "refresh_ms", g.cfg.refresh_ms);
    jw_int(w, "usbpcap_interfaces", g.devs.hub_count);
    jw_obj_end(w);

    jw_arr_begin(w, "hubs");
    for (i = 1; i <= DEV_MAX_HUBS; ++i) {
        hub_capture *c = g.hubs[i];
        ring_stats st;
        int a;
        if (!c) continue;
        ring_get_stats(&c->r, &st);
        jw_obj_begin(w, NULL);
        jw_int(w, "hub", i);
        jw_bool(w, "reader_alive", c->reader_alive != 0);
        jw_arr_begin(w, "filter_addresses");
        for (a = 0; a < 128; ++a) if (filter_is_set(&c->filter, (unsigned)a)) jw_int(w, NULL, a);
        jw_arr_end(w);
        jw_uint(w, "records_held", st.count);
        jw_uint(w, "bytes_held", st.bytes);
        jw_uint(w, "ring_max_bytes", st.max_bytes);
        jw_uint(w, "retain_s", st.retain_us / 1000000u);
        jw_uint(w, "records_total", st.total_records);
        jw_uint(w, "records_evicted", st.evicted_records);
        jw_uint(w, "alloc_failures", st.alloc_failures);
        if (st.count) {
            util_unix_us_to_iso_local(st.oldest_ts, tmp, sizeof(tmp));
            jw_str(w, "oldest", tmp);
            util_unix_us_to_iso_local(st.newest_ts, tmp, sizeof(tmp));
            jw_str(w, "newest", tmp);
        }
        EnterCriticalSection(&c->lock);
        jw_str(w, "last_error", c->last_error[0] ? c->last_error : NULL);
        jw_uint(w, "last_win32_error", c->last_win32_error);
        LeaveCriticalSection(&c->lock);
        jw_obj_end(w);
    }
    jw_arr_end(w);

    jw_arr_begin(w, "targets");
    for (i = 0; i < MAX_TARGETS; ++i) if (g.targets[i].in_use) write_target(w, NULL, &g.targets[i]);
    jw_arr_end(w);

    jw_arr_begin(w, "sessions");
    for (i = 0; i < MAX_SESSIONS; ++i) {
        session_t *s = &g.sessions[i];
        if (!s->in_use) continue;
        jw_obj_begin(w, NULL);
        jw_str(w, "session_id", s->id);
        jw_str(w, "label", s->label);
        util_unix_us_to_iso_local(s->start_us, tmp, sizeof(tmp));
        jw_str(w, "started", tmp);
        jw_int(w, "marks", s->mark_count);
        jw_bool(w, "stopping", s->stopping);
        jw_obj_end(w);
    }
    jw_arr_end(w);
    LeaveCriticalSection(&g.lock);
    ok_msg(r, "worker running%s", g.cfg.dry_run ? " (dry-run)" : "");
}

static int parse_vid_pid(const json_value *req, unsigned *vid, unsigned *pid, int *have, resp_t *r)
{
    const char *v = json_get_str(req, "vid");
    const char *p = json_get_str(req, "pid");
    *have = 0;
    if (!v && !p) return 1;
    if (!v || !p) { fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "vid and pid must be given together"); return 0; }
    if (!util_parse_hex16(v, vid) || !util_parse_hex16(p, pid)) {
        fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "vid/pid must be 1-4 hex digits, e.g. 046D");
        return 0;
    }
    *have = 1;
    return 1;
}

static int get_int_arg(const json_value *req, const char *key, long long def, long long lo, long long hi,
                       long long *out, resp_t *r)
{
    long long v = def;
    int rc = json_get_int(req, key, &v);
    if (rc < 0 || v < lo || v > hi) {
        char msg[128];
        snprintf(msg, sizeof(msg), "%s must be an integer in %lld..%lld", key, lo, hi);
        fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", msg);
        return 0;
    }
    *out = v;
    return 1;
}

static void cmd_devices(const json_value *req, jw *w, resp_t *r)
{
    unsigned vid = 0, pid = 0;
    int have = 0, i, shown = 0;
    device_table fresh;

    if (!parse_vid_pid(req, &vid, &pid, &have, r)) return;
    devices_init(&fresh);
    if (g.cfg.dry_run) devices_fill_dry_run(&fresh);
    else devices_enumerate(&fresh);

    EnterCriticalSection(&g.lock);
    refresh_devices_locked_swap(&fresh);
    update_targets_from_devices();
    jw_int(w, "usbpcap_interfaces", g.devs.hub_count);
    jw_arr_begin(w, "devices");
    for (i = 0; i < g.devs.count; ++i) {
        const usb_device *d = &g.devs.items[i];
        if (have && (d->vid != vid || d->pid != pid)) continue;
        devices_write_json(w, NULL, d);
        shown++;
    }
    jw_arr_end(w);
    LeaveCriticalSection(&g.lock);

    if (have && shown == 0) fail_msg(r, ST_NOT_FOUND, "NOT_FOUND", "no device matches vid/pid");
    else {
        char msg[64];
        snprintf(msg, sizeof(msg), "%d device(s)", shown);
        ok_msg(r, "%s", msg);
    }
}

static void cmd_arm(const json_value *req, jw *w, resp_t *r)
{
    unsigned vid = 0, pid = 0;
    int have_vp = 0, have_hub, have_addr, follow = 0, i, matches = 0, slot = -1;
    long long hub = 0, addr = 0, buffer_mb, retain_s;
    const usb_device *match = NULL;
    device_table fresh;
    target_t *t;
    unsigned long w32 = 0;

    if (!parse_vid_pid(req, &vid, &pid, &have_vp, r)) return;
    have_hub = json_get_int(req, "hub", &hub);
    have_addr = json_get_int(req, "addr", &addr);
    if (have_hub < 0 || have_addr < 0 || (have_hub && (hub < 1 || hub > DEV_MAX_HUBS)) ||
        (have_addr && (addr < 1 || addr > 127))) {
        fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "hub must be 1..64 and addr 1..127");
        return;
    }
    if (!have_vp && !(have_hub && have_addr)) {
        fail_msg(r, ST_FAILED, "INVALID_ARGUMENT",
                 "explicit target required: vid+pid, or hub+addr (capturing a whole hub is not supported)");
        return;
    }
    if (json_get_bool(req, "follow_replug", &follow) < 0) {
        fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "follow_replug must be a boolean");
        return;
    }
    if (!get_int_arg(req, "buffer_mb", 64, 1, 1024, &buffer_mb, r)) return;
    if (!get_int_arg(req, "retain_s", 60, 1, 3600, &retain_s, r)) return;

    devices_init(&fresh);
    if (g.cfg.dry_run) devices_fill_dry_run(&fresh);
    else devices_enumerate(&fresh);

    EnterCriticalSection(&g.lock);
    refresh_devices_locked_swap(&fresh);
    update_targets_from_devices();

    for (i = 0; i < g.devs.count; ++i) {
        const usb_device *d = &g.devs.items[i];
        if (d->is_hub) continue;
        if (have_vp && (d->vid != vid || d->pid != pid)) continue;
        if (have_hub && d->hub != (int)hub) continue;
        if (have_addr && d->address != (unsigned)addr) continue;
        if (!match) match = d;
        matches++;
    }
    if (matches == 0) {
        LeaveCriticalSection(&g.lock);
        fail_msg(r, ST_NOT_FOUND, "NOT_FOUND", "no connected device matches the target");
        return;
    }
    if (matches > 1) {
        jw_arr_begin(w, "candidates");
        for (i = 0; i < g.devs.count; ++i) {
            const usb_device *d = &g.devs.items[i];
            if (d->is_hub) continue;
            if (have_vp && (d->vid != vid || d->pid != pid)) continue;
            if (have_hub && d->hub != (int)hub) continue;
            if (have_addr && d->address != (unsigned)addr) continue;
            devices_write_json(w, NULL, d);
        }
        jw_arr_end(w);
        LeaveCriticalSection(&g.lock);
        fail_msg(r, ST_FAILED, "AMBIGUOUS", "more than one device matches; add hub and addr");
        return;
    }

    /* already armed? */
    for (i = 0; i < MAX_TARGETS; ++i) {
        t = &g.targets[i];
        if (t->in_use && t->hub == match->hub && match->address < 128 && t->addrs[match->address]) {
            if (follow && !t->follow_replug) {
                t->follow_replug = 1;
                apply_hub_filter(t->hub, &w32);
            }
            write_target(w, "target", t);
            jw_bool(w, "already_armed", 1);
            LeaveCriticalSection(&g.lock);
            ok_msg(r, "target already armed", NULL);
            return;
        }
        if (!t->in_use && slot < 0) slot = i;
    }
    if (slot < 0) {
        LeaveCriticalSection(&g.lock);
        fail_msg(r, ST_FAILED, "LIMIT", "too many armed targets");
        return;
    }

    t = &g.targets[slot];
    memset(t, 0, sizeof(*t));
    t->in_use = 1;
    t->id = ++g.next_target_id;
    t->vid = match->vid;
    t->pid = match->pid;
    t->hub = match->hub;
    t->current_addr = match->address;
    if (match->address < 128) t->addrs[match->address] = 1;
    t->follow_replug = follow;
    t->armed_us = util_now_unix_us();
    snprintf(t->name, sizeof(t->name), "%s", match->name);

    if (!g.hubs[t->hub]) {
        USBPCAP_ADDRESS_FILTER f;
        int any;
        char err[256];
        hub_capture *c = (hub_capture *)calloc(1, sizeof(hub_capture));
        compute_hub_filter(t->hub, &f, &any);
        if (!c || !capture_open(c, t->hub, &f, g.cfg.snaplen, g.cfg.kernel_buffer,
                                (size_t)buffer_mb * 1024u * 1024u, (unsigned)retain_s, g.cfg.dry_run,
                                err, sizeof(err), &w32)) {
            if (!c) snprintf(err, sizeof(err), "out of memory");
            free(c);
            t->in_use = 0;
            LeaveCriticalSection(&g.lock);
            fail_msg(r, ST_FAILED, "DRIVER_ERROR", err);
            r->win32_error = w32;
            return;
        }
        g.hubs[t->hub] = c;
    } else if (!apply_hub_filter(t->hub, &w32)) {
        t->in_use = 0;
        apply_hub_filter(t->hub, &w32);
        LeaveCriticalSection(&g.lock);
        fail_msg(r, ST_FAILED, "DRIVER_ERROR", "IOCTL_USBPCAP_START_FILTERING failed");
        r->win32_error = w32;
        return;
    }
    write_target(w, "target", t);
    jw_bool(w, "already_armed", 0);
    jw_uint(w, "ring_max_bytes", g.hubs[t->hub]->r.max_bytes);
    jw_uint(w, "retain_s", g.hubs[t->hub]->r.retain_us / 1000000u);
    LeaveCriticalSection(&g.lock);
    ok_msg(r, "target armed", NULL);
}

static void cmd_disarm(const json_value *req, jw *w, resp_t *r)
{
    long long id = 0;
    int all = 0, rc, i, removed = 0;
    unsigned long w32;

    rc = json_get_int(req, "target", &id);
    if (json_get_bool(req, "all", &all) < 0 || rc < 0 || (rc == 0 && !all) || (rc == 1 && all)) {
        fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "give either target <id> or all");
        return;
    }
    EnterCriticalSection(&g.lock);
    for (i = 0; i < MAX_TARGETS; ++i) {
        target_t *t = &g.targets[i];
        if (!t->in_use || (!all && t->id != (int)id)) continue;
        if (t->session_refs) {
            LeaveCriticalSection(&g.lock);
            fail_msg(r, ST_FAILED, "CONFLICT", "target is used by an active session; stop the session first");
            return;
        }
    }
    jw_arr_begin(w, "disarmed");
    for (i = 0; i < MAX_TARGETS; ++i) {
        target_t *t = &g.targets[i];
        int hub;
        if (!t->in_use || (!all && t->id != (int)id)) continue;
        jw_int(w, NULL, t->id);
        hub = t->hub;
        t->in_use = 0;
        apply_hub_filter(hub, &w32);
        removed++;
    }
    jw_arr_end(w);
    LeaveCriticalSection(&g.lock);
    if (!removed && !all) fail_msg(r, ST_NOT_FOUND, "NOT_FOUND", "unknown target id");
    else ok_msg(r, "disarmed", NULL);
}

static void write_session_core(jw *w, const session_t *s)
{
    char tmp[64];
    jw_str(w, "session_id", s->id);
    jw_str(w, "label", s->label);
    util_unix_us_to_iso_local(s->start_us, tmp, sizeof(tmp));
    jw_str(w, "start_system_time", tmp);
    jw_uint(w, "start_unix_us", s->start_us);
    jw_int(w, "start_qpc", s->start_qpc);
    jw_uint(w, "pre_roll_ms", s->pre_roll_ms);
}

static void cmd_start(const json_value *req, jw *w, resp_t *r)
{
    const char *label = json_get_str(req, "label");
    long long pre_roll, target_id = 0;
    int have_target, i, slot = -1, n;
    session_t *s;
    char stamp[32], clean[MAX_LABEL + 1];
    int64_t q = qpc_now();
    uint64_t now = util_now_unix_us();

    if (label && strlen(label) > MAX_LABEL) { fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "label too long (max 48)"); return; }
    if (!get_int_arg(req, "pre_roll_ms", 2000, 0, 3600000, &pre_roll, r)) return;
    have_target = json_get_int(req, "target", &target_id);
    if (have_target < 0) { fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "target must be an integer"); return; }

    EnterCriticalSection(&g.lock);
    if (armed_count() == 0) {
        LeaveCriticalSection(&g.lock);
        fail_msg(r, ST_FAILED, "NOT_ARMED", "no armed target; run arm first");
        return;
    }
    if (have_target && !find_target((int)target_id)) {
        LeaveCriticalSection(&g.lock);
        fail_msg(r, ST_NOT_FOUND, "NOT_FOUND", "unknown target id");
        return;
    }
    for (i = 0; i < MAX_SESSIONS; ++i) if (!g.sessions[i].in_use) { slot = i; break; }
    if (slot < 0) {
        LeaveCriticalSection(&g.lock);
        fail_msg(r, ST_FAILED, "LIMIT", "too many active sessions");
        return;
    }
    s = &g.sessions[slot];
    memset(s, 0, sizeof(*s));
    s->in_use = 1;
    s->start_us = now;
    s->start_qpc = q;
    s->pre_roll_ms = (uint32_t)pre_roll;
    util_sanitize_label(label, clean, sizeof(clean));
    snprintf(s->label, sizeof(s->label), "%s", label ? label : "");
    util_session_stamp(now, stamp, sizeof(stamp));
    snprintf(s->id, sizeof(s->id), "%s%s%s", stamp, clean[0] ? "-" : "", clean);
    for (n = 2; ; ++n) {
        int dup = 0;
        for (i = 0; i < MAX_SESSIONS; ++i) if (i != slot && g.sessions[i].in_use && strcmp(g.sessions[i].id, s->id) == 0) dup = 1;
        if (!dup) break;
        snprintf(s->id, sizeof(s->id), "%s%s%s-%d", stamp, clean[0] ? "-" : "", clean, n);
    }
    for (i = 0; i < MAX_TARGETS; ++i) {
        target_t *t = &g.targets[i];
        if (!t->in_use || (have_target && t->id != (int)target_id)) continue;
        s->target_ids[s->target_count++] = t->id;
        t->session_refs++;
    }
    write_session_core(w, s);
    jw_arr_begin(w, "targets");
    for (i = 0; i < s->target_count; ++i) write_target(w, NULL, find_target(s->target_ids[i]));
    jw_arr_end(w);
    LeaveCriticalSection(&g.lock);
    ok_msg(r, "session started: %s", s->id);
}

static void cmd_mark(const json_value *req, jw *w, resp_t *r)
{
    const char *sid = json_get_str(req, "session");
    const char *text = json_get_str(req, "text");
    session_t *s;
    mark_t *m;
    char tmp[64];

    if (!sid || !text) { fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "session and text are required"); return; }
    if (strlen(text) > MAX_MARK_TEXT) { fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "text too long (max 200)"); return; }
    EnterCriticalSection(&g.lock);
    s = find_session(sid);
    if (!s || s->stopping) {
        LeaveCriticalSection(&g.lock);
        fail_msg(r, ST_NOT_FOUND, "NOT_FOUND", "unknown or stopping session");
        return;
    }
    if (s->mark_count == s->mark_cap) {
        int nc = s->mark_cap ? s->mark_cap * 2 : 16;
        mark_t *nm;
        if (nc > 4096) { LeaveCriticalSection(&g.lock); fail_msg(r, ST_FAILED, "LIMIT", "too many marks"); return; }
        nm = (mark_t *)realloc(s->marks, (size_t)nc * sizeof(mark_t));
        if (!nm) { LeaveCriticalSection(&g.lock); fail_msg(r, ST_FAILED, "INTERNAL", "out of memory"); return; }
        s->marks = nm;
        s->mark_cap = nc;
    }
    m = &s->marks[s->mark_count++];
    m->ts_us = util_now_unix_us();
    m->qpc = qpc_now();
    snprintf(m->text, sizeof(m->text), "%s", text);
    jw_str(w, "session_id", s->id);
    jw_int(w, "mark_index", s->mark_count - 1);
    util_unix_us_to_iso_local(m->ts_us, tmp, sizeof(tmp));
    jw_str(w, "system_time", tmp);
    jw_uint(w, "unix_us", m->ts_us);
    jw_int(w, "qpc", m->qpc);
    LeaveCriticalSection(&g.lock);
    ok_msg(r, "mark recorded", NULL);
}

/* ---- slicing and writing evidence ---- */

typedef struct {
    int hub;
    hub_capture *cap;          /* pinned by session refs while used */
    unsigned char addrset[128];
    int follow;
} hub_sel;

typedef struct {
    hub_sel hubs[MAX_TARGETS];
    int hub_count;
    target_t targets[MAX_TARGETS];
    int target_count;
} selection;

/* g.lock held. ids == NULL -> all armed targets */
static void build_selection(const int *ids, int id_count, selection *sel)
{
    int i, k, a;
    memset(sel, 0, sizeof(*sel));
    for (i = 0; i < MAX_TARGETS; ++i) {
        target_t *t = &g.targets[i];
        hub_sel *h = NULL;
        if (!t->in_use) continue;
        if (ids) {
            int found = 0;
            for (k = 0; k < id_count; ++k) if (ids[k] == t->id) found = 1;
            if (!found) continue;
        }
        sel->targets[sel->target_count++] = *t;
        for (k = 0; k < sel->hub_count; ++k) if (sel->hubs[k].hub == t->hub) h = &sel->hubs[k];
        if (!h) {
            h = &sel->hubs[sel->hub_count++];
            h->hub = t->hub;
            h->cap = g.hubs[t->hub];
        }
        for (a = 1; a < 128; ++a) if (t->addrs[a]) h->addrset[a] = 1;
        if (t->follow_replug) { h->follow = 1; h->addrset[0] = 1; }
    }
}

/* g.lock held */
static void pin_selection(const selection *sel, int delta)
{
    int i;
    for (i = 0; i < sel->target_count; ++i) {
        target_t *t = find_target(sel->targets[i].id);
        if (!t) continue;
        t->session_refs += delta;
        if (t->session_refs < 0) t->session_refs = 0;
    }
}

static int cmp_entry_ts(const void *a, const void *b)
{
    const ring_entry *x = (const ring_entry *)a, *y = (const ring_entry *)b;
    if (x->ts_us < y->ts_us) return -1;
    if (x->ts_us > y->ts_us) return 1;
    return 0;
}

typedef struct {
    uint64_t t0, t1;
    size_t records;
    size_t bytes;
    int window_complete;
    uint64_t oldest_held;
    char pcap_path[MAX_PATH * 3];
    char json_path[MAX_PATH * 3];
    char out_dir[MAX_PATH * 3];
} evidence_result;

/* Collects [t0,t1] from every selected hub and writes capture.pcap.
 * Called WITHOUT g.lock: the hub captures are pinned through session_refs
 * (disarm is refused while refs > 0), so file I/O never blocks start/mark. */
static int write_evidence(const selection *sel, uint64_t t0, uint64_t t1, const wchar_t *dir,
                          evidence_result *res, resp_t *r)
{
    ring_slice slices[MAX_TARGETS];
    ring_entry *all = NULL;
    size_t total = 0, k = 0;
    int i, ok = 1;
    wchar_t path[MAX_PATH];
    unsigned long w32 = 0;

    memset(slices, 0, sizeof(slices));
    res->t0 = t0;
    res->t1 = t1;
    res->window_complete = 1;
    res->oldest_held = 0;
    for (i = 0; i < sel->hub_count; ++i) {
        hub_capture *c = sel->hubs[i].cap;
        if (!c) continue;
        if (!ring_collect(&c->r, t0, t1, sel->hubs[i].addrset, &slices[i])) {
            fail_msg(r, ST_FAILED, "INTERNAL", "out of memory while collecting records");
            ok = 0;
            goto done;
        }
        if (slices[i].newest_evicted_ts >= t0) res->window_complete = 0;
        if (slices[i].oldest_held_ts && (!res->oldest_held || slices[i].oldest_held_ts < res->oldest_held))
            res->oldest_held = slices[i].oldest_held_ts;
        total += slices[i].count;
    }
    if (total) {
        all = (ring_entry *)malloc(total * sizeof(ring_entry));
        if (!all) { fail_msg(r, ST_FAILED, "INTERNAL", "out of memory"); ok = 0; goto done; }
        for (i = 0; i < sel->hub_count; ++i) {
            memcpy(all + k, slices[i].entries, slices[i].count * sizeof(ring_entry));
            k += slices[i].count;
        }
        if (sel->hub_count > 1) qsort(all, total, sizeof(ring_entry), cmp_entry_ts);
    }
    res->records = total;
    res->bytes = 0;
    for (k = 0; k < total; ++k) res->bytes += all[k].len;

    if (!util_mkdirs(dir)) {
        fail_msg(r, ST_FAILED, "IO_ERROR", "cannot create output directory");
        r->win32_error = GetLastError();
        ok = 0;
        goto done;
    }
    _snwprintf(path, MAX_PATH, L"%ls\\capture.pcap", dir);
    path[MAX_PATH - 1] = L'\0';
    if (!pcap_write_file(path, g.cfg.snaplen, all, total, &w32)) {
        fail_msg(r, ST_FAILED, "IO_ERROR",
                 w32 == ERROR_FILE_EXISTS ? "capture.pcap already exists (evidence is never overwritten)" : "cannot write capture.pcap");
        r->win32_error = w32;
        ok = 0;
        goto done;
    }
    util_wide_to_utf8(path, res->pcap_path, sizeof(res->pcap_path));
    util_wide_to_utf8(dir, res->out_dir, sizeof(res->out_dir));
    _snwprintf(path, MAX_PATH, L"%ls\\session.json", dir);
    path[MAX_PATH - 1] = L'\0';
    util_wide_to_utf8(path, res->json_path, sizeof(res->json_path));

done:
    free(all);
    for (i = 0; i < sel->hub_count; ++i) ring_slice_free(&slices[i]);
    return ok;
}

static int resolve_out_dir(const json_value *req, const char *session_id, wchar_t *dir, resp_t *r)
{
    const char *out = json_get_str(req, "out");
    if (out) {
        if (!util_utf8_to_wide(out, dir, MAX_PATH)) {
            fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "out is not a valid path");
            return 0;
        }
        if (!util_path_under_root(g.cfg.output_root, dir)) {
            fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "out must be inside the worker output root (see status.worker.output_root)");
            return 0;
        }
    } else {
        wchar_t wid[128];
        util_utf8_to_wide(session_id, wid, 128);
        _snwprintf(dir, MAX_PATH, L"%ls\\%ls", g.cfg.output_root, wid);
        dir[MAX_PATH - 1] = L'\0';
    }
    return 1;
}

static void write_evidence_json(jw *w, const evidence_result *e, const selection *sel)
{
    char tmp[64];
    int i;
    jw_obj_begin(w, "window");
    util_unix_us_to_iso_local(e->t0, tmp, sizeof(tmp));
    jw_str(w, "from_system_time", tmp);
    util_unix_us_to_iso_local(e->t1, tmp, sizeof(tmp));
    jw_str(w, "to_system_time", tmp);
    jw_uint(w, "from_unix_us", e->t0);
    jw_uint(w, "to_unix_us", e->t1);
    jw_bool(w, "complete", e->window_complete);
    if (e->oldest_held) {
        util_unix_us_to_iso_local(e->oldest_held, tmp, sizeof(tmp));
        jw_str(w, "oldest_record_held", tmp);
    }
    jw_obj_end(w);
    jw_obj_begin(w, "capture");
    jw_str(w, "pcap", e->pcap_path);
    jw_str(w, "session_json", e->json_path);
    jw_str(w, "directory", e->out_dir);
    jw_uint(w, "records", e->records);
    jw_uint(w, "bytes", e->bytes);
    jw_str(w, "link_type", "DLT_USBPCAP(249)");
    jw_obj_end(w);
    jw_arr_begin(w, "targets");
    for (i = 0; i < sel->target_count; ++i) write_target(w, NULL, &sel->targets[i]);
    jw_arr_end(w);
}

static int save_session_json(const char *path_utf8, const char *json)
{
    wchar_t wpath[MAX_PATH];
    HANDLE h;
    DWORD written = 0;
    int ok;
    if (!util_utf8_to_wide(path_utf8, wpath, MAX_PATH)) return 0;
    h = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, json, (DWORD)strlen(json), &written, NULL) && written == strlen(json);
    WriteFile(h, "\n", 1, &written, NULL);
    CloseHandle(h);
    return ok;
}

/* builds the sidecar document (also embedded in the response) */
static char *build_sidecar(const char *kind, const session_t *s, uint64_t stop_us, int64_t stop_qpc,
                           uint32_t post_roll_ms, const evidence_result *e, const selection *sel)
{
    jw d;
    char tmp[64];
    int i;
    char *result = NULL;
    jw_init(&d);
    jw_obj_begin(&d, NULL);
    jw_int(&d, "schema_version", 1);
    jw_obj_begin(&d, "tool");
    jw_str(&d, "name", TOOL_NAME);
    jw_str(&d, "version", TOOL_VERSION);
    jw_obj_end(&d);
    jw_str(&d, "kind", kind);
    jw_bool(&d, "dry_run", g.cfg.dry_run);
    jw_int(&d, "qpc_frequency_hz", g.qpc_freq.QuadPart);
    if (s) {
        write_session_core(&d, s);
        util_unix_us_to_iso_local(stop_us, tmp, sizeof(tmp));
        jw_str(&d, "stop_system_time", tmp);
        jw_uint(&d, "stop_unix_us", stop_us);
        jw_int(&d, "stop_qpc", stop_qpc);
        jw_uint(&d, "post_roll_ms", post_roll_ms);
        jw_arr_begin(&d, "marks");
        for (i = 0; i < s->mark_count; ++i) {
            jw_obj_begin(&d, NULL);
            util_unix_us_to_iso_local(s->marks[i].ts_us, tmp, sizeof(tmp));
            jw_str(&d, "system_time", tmp);
            jw_uint(&d, "unix_us", s->marks[i].ts_us);
            jw_int(&d, "qpc", s->marks[i].qpc);
            jw_str(&d, "text", s->marks[i].text);
            jw_obj_end(&d);
        }
        jw_arr_end(&d);
    }
    write_evidence_json(&d, e, sel);
    jw_obj_end(&d);
    if (jw_result(&d)) result = _strdup(jw_result(&d));
    jw_free(&d);
    return result;
}

static void cmd_stop(const json_value *req, jw *w, resp_t *r)
{
    const char *sid = json_get_str(req, "session");
    long long post_roll;
    session_t *s, snap;
    selection sel;
    uint64_t stop_us;
    int64_t stop_qpc;
    wchar_t dir[MAX_PATH];
    evidence_result e;
    char *sidecar;
    int i, ok;

    if (!sid) { fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "session is required"); return; }
    if (!get_int_arg(req, "post_roll_ms", 500, 0, 10000, &post_roll, r)) return;
    stop_qpc = qpc_now();
    stop_us = util_now_unix_us();

    EnterCriticalSection(&g.lock);
    s = find_session(sid);
    if (!s || s->stopping) {
        LeaveCriticalSection(&g.lock);
        fail_msg(r, ST_NOT_FOUND, "NOT_FOUND", "unknown or already stopping session");
        return;
    }
    if (!resolve_out_dir(req, s->id, dir, r)) { LeaveCriticalSection(&g.lock); return; }
    s->stopping = 1;
    LeaveCriticalSection(&g.lock);

    if (post_roll > 0) Sleep((DWORD)post_roll);

    /* session refs keep the captures alive; stopping blocks new marks */
    EnterCriticalSection(&g.lock);
    build_selection(s->target_ids, s->target_count, &sel);
    snap = *s;
    LeaveCriticalSection(&g.lock);

    memset(&e, 0, sizeof(e));
    ok = write_evidence(&sel, snap.start_us - (uint64_t)snap.pre_roll_ms * 1000u,
                        stop_us + (uint64_t)post_roll * 1000u, dir, &e, r);
    sidecar = ok ? build_sidecar("session", &snap, stop_us, stop_qpc, (uint32_t)post_roll, &e, &sel) : NULL;

    /* release the session */
    EnterCriticalSection(&g.lock);
    for (i = 0; i < s->target_count; ++i) {
        target_t *t = find_target(s->target_ids[i]);
        if (t && t->session_refs > 0) t->session_refs--;
    }
    free(s->marks);
    memset(s, 0, sizeof(*s));
    LeaveCriticalSection(&g.lock);

    if (!ok) return;
    if (!sidecar || !save_session_json(e.json_path, sidecar)) {
        free(sidecar);
        fail_msg(r, ST_FAILED, "IO_ERROR", "capture.pcap written but session.json could not be written");
        return;
    }
    jw_raw(w, "session", sidecar);
    free(sidecar);
    {
        char msg[MAX_PATH * 3 + 64];
        snprintf(msg, sizeof(msg), "%zu records -> %s", e.records, e.pcap_path);
        ok_msg(r, "%s", msg);
    }
}

static void cmd_snapshot(const json_value *req, jw *w, resp_t *r)
{
    long long last_s, target_id = 0;
    int have_target, id;
    selection sel;
    uint64_t now = util_now_unix_us();
    char stamp[32], sid[64];
    wchar_t dir[MAX_PATH];
    evidence_result e;
    char *sidecar;
    int ok;

    if (!get_int_arg(req, "last_s", 10, 1, 3600, &last_s, r)) return;
    have_target = json_get_int(req, "target", &target_id);
    if (have_target < 0) { fail_msg(r, ST_FAILED, "INVALID_ARGUMENT", "target must be an integer"); return; }
    util_session_stamp(now, stamp, sizeof(stamp));
    snprintf(sid, sizeof(sid), "%s-snapshot", stamp);

    EnterCriticalSection(&g.lock);
    if (armed_count() == 0) {
        LeaveCriticalSection(&g.lock);
        fail_msg(r, ST_FAILED, "NOT_ARMED", "no armed target; run arm first");
        return;
    }
    if (have_target && !find_target((int)target_id)) {
        LeaveCriticalSection(&g.lock);
        fail_msg(r, ST_NOT_FOUND, "NOT_FOUND", "unknown target id");
        return;
    }
    if (!resolve_out_dir(req, sid, dir, r)) { LeaveCriticalSection(&g.lock); return; }
    id = (int)target_id;
    build_selection(have_target ? &id : NULL, have_target ? 1 : 0, &sel);
    pin_selection(&sel, +1);
    LeaveCriticalSection(&g.lock);

    memset(&e, 0, sizeof(e));
    ok = write_evidence(&sel, now - (uint64_t)last_s * 1000000u, now, dir, &e, r);
    sidecar = ok ? build_sidecar("snapshot", NULL, 0, 0, 0, &e, &sel) : NULL;

    EnterCriticalSection(&g.lock);
    pin_selection(&sel, -1);
    LeaveCriticalSection(&g.lock);

    if (!ok) return;
    if (!sidecar || !save_session_json(e.json_path, sidecar)) {
        free(sidecar);
        fail_msg(r, ST_FAILED, "IO_ERROR", "capture.pcap written but session.json could not be written");
        return;
    }
    jw_str(w, "snapshot_id", sid);
    jw_raw(w, "session", sidecar);
    free(sidecar);
    {
        char msg[MAX_PATH * 3 + 64];
        snprintf(msg, sizeof(msg), "%zu records -> %s", e.records, e.pcap_path);
        ok_msg(r, "%s", msg);
    }
}

static void cmd_shutdown(const json_value *req, jw *w, resp_t *r)
{
    (void)req;
    (void)w;
    r->shutdown = 1;
    ok_msg(r, "worker stopping", NULL);
}

typedef void (*cmd_fn)(const json_value *, jw *, resp_t *);
static const struct { const char *name; cmd_fn fn; } COMMANDS[] = {
    { "status", cmd_status },
    { "devices", cmd_devices },
    { "arm", cmd_arm },
    { "disarm", cmd_disarm },
    { "start", cmd_start },
    { "mark", cmd_mark },
    { "stop", cmd_stop },
    { "snapshot", cmd_snapshot },
    { "shutdown", cmd_shutdown },
};

/* Returns malloc'ed response JSON. */
static char *handle_request(const char *text, size_t len, int64_t received_qpc, int *shutdown)
{
    char err[128];
    json_value *req = json_parse(text, len, err, sizeof(err));
    const char *cmd = NULL;
    jw w;
    resp_t r;
    size_t i;
    char *out = NULL;
    char tmp[64];

    memset(&r, 0, sizeof(r));
    jw_init(&w);
    jw_obj_begin(&w, NULL);
    jw_int(&w, "schema_version", 1);
    jw_obj_begin(&w, "tool");
    jw_str(&w, "name", TOOL_NAME);
    jw_str(&w, "version", TOOL_VERSION);
    jw_obj_end(&w);

    if (!req || req->type != JSON_OBJECT) {
        char msg[200];
        snprintf(msg, sizeof(msg), "invalid request JSON: %s", req ? "not an object" : err);
        fail_msg(&r, ST_FAILED, "BAD_REQUEST", msg);
    } else {
        const char *id = json_get_str(req, "id");
        cmd = json_get_str(req, "cmd");
        if (id) jw_str(&w, "request_id", id);
        jw_str(&w, "command", cmd);
        if (!cmd) fail_msg(&r, ST_FAILED, "BAD_REQUEST", "missing cmd");
        else {
            for (i = 0; i < sizeof(COMMANDS) / sizeof(COMMANDS[0]); ++i) {
                if (strcmp(COMMANDS[i].name, cmd) == 0) { COMMANDS[i].fn(req, &w, &r); break; }
            }
            if (i == sizeof(COMMANDS) / sizeof(COMMANDS[0])) fail_msg(&r, ST_FAILED, "UNKNOWN_COMMAND", "unknown cmd");
        }
    }
    if (!r.status) fail_msg(&r, ST_FAILED, "INTERNAL", "handler produced no status");
    jw_str(&w, "status", r.status);
    jw_str(&w, "message", r.message);
    if (r.error_code) {
        jw_obj_begin(&w, "error");
        jw_str(&w, "code", r.error_code);
        jw_uint(&w, "win32_error", r.win32_error);
        jw_obj_end(&w);
    }
    jw_obj_begin(&w, "timing");
    jw_int(&w, "qpc_frequency_hz", g.qpc_freq.QuadPart);
    jw_int(&w, "received_qpc", received_qpc);
    jw_int(&w, "completed_qpc", qpc_now());
    util_unix_us_to_iso_local(util_now_unix_us(), tmp, sizeof(tmp));
    jw_str(&w, "completed_system_time", tmp);
    jw_obj_end(&w);
    jw_obj_end(&w);

    if (jw_result(&w)) out = _strdup(jw_result(&w));
    jw_free(&w);
    json_free(req);
    *shutdown = r.shutdown;
    if (!out) out = _strdup("{\"schema_version\":1,\"status\":\"FAILED\",\"message\":\"out of memory\"}");
    return out;
}

/* ------------------------------------------------------------------ */
/* pipe server                                                         */

static int make_pipe_security(SECURITY_ATTRIBUTES *sa, char *err, size_t errcap)
{
    HANDLE token = NULL;
    DWORD size = 0;
    TOKEN_USER *user = NULL;
    char *sid = NULL;
    char sddl[512];
    PSECURITY_DESCRIPTOR sd = NULL;
    int ok = 0;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) goto done;
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    user = (TOKEN_USER *)malloc(size);
    if (!user || !GetTokenInformation(token, TokenUser, user, size, &size)) goto done;
    if (!ConvertSidToStringSidA(user->User.Sid, &sid)) goto done;
    /* Only SYSTEM and the user that started the worker; medium-integrity
     * (non-elevated) clients of that user may write. */
    snprintf(sddl, sizeof(sddl), "D:P(A;;GA;;;SY)(A;;GA;;;%s)S:(ML;;NW;;;ME)", sid);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &sd, NULL)) goto done;
    sa->nLength = sizeof(*sa);
    sa->lpSecurityDescriptor = sd;
    sa->bInheritHandle = FALSE;
    ok = 1;
done:
    if (!ok) snprintf(err, errcap, "cannot build pipe security descriptor (%lu)", GetLastError());
    if (sid) LocalFree(sid);
    free(user);
    if (token) CloseHandle(token);
    return ok;
}

static DWORD WINAPI connection_thread(LPVOID param)
{
    HANDLE pipe = (HANDLE)param;
    char *buf = (char *)malloc(65536);
    size_t len = 0, cap = 65536;
    int64_t received = 0;
    int shutdown = 0;

    if (!buf) goto done;
    for (;;) {
        DWORD got = 0;
        BOOL ok = ReadFile(pipe, buf + len, (DWORD)(cap - len), &got, NULL);
        len += got;
        if (ok) break;
        if (GetLastError() != ERROR_MORE_DATA) goto done;
        if (cap >= MAX_REQUEST) goto done;
        {
            char *nb = (char *)realloc(buf, cap * 2);
            if (!nb) goto done;
            buf = nb;
            cap *= 2;
        }
    }
    received = qpc_now();
    {
        char *resp = handle_request(buf, len, received, &shutdown);
        DWORD written = 0;
        WriteFile(pipe, resp, (DWORD)strlen(resp), &written, NULL);
        FlushFileBuffers(pipe);
        free(resp);
    }
done:
    free(buf);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    if (shutdown) {
        HANDLE poke;
        InterlockedExchange(&g.running, 0);
        SetEvent(g.stop_event);
        /* unblock ConnectNamedPipe in the accept loop */
        poke = CreateFileA(g.cfg.pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (poke != INVALID_HANDLE_VALUE) CloseHandle(poke);
    }
    InterlockedDecrement(&g.active_conns);
    return 0;
}

static DWORD WINAPI refresh_thread(LPVOID param)
{
    (void)param;
    while (WaitForSingleObject(g.stop_event, g.cfg.refresh_ms) == WAIT_TIMEOUT) {
        device_table fresh;
        int any;
        if (g.cfg.dry_run) continue;
        EnterCriticalSection(&g.lock);
        any = armed_count() > 0;
        LeaveCriticalSection(&g.lock);
        if (!any) continue;
        devices_init(&fresh);
        devices_enumerate(&fresh);
        EnterCriticalSection(&g.lock);
        refresh_devices_locked_swap(&fresh);
        update_targets_from_devices();
        LeaveCriticalSection(&g.lock);
    }
    return 0;
}

int worker_serve(const worker_config *cfg)
{
    SECURITY_ATTRIBUTES sa;
    char err[160];
    int first = 1, i, rc = EXIT_OK;
    HANDLE refresher;
    char root_utf8[MAX_PATH * 3];

    memset(&g, 0, sizeof(g));
    g.cfg = *cfg;
    InitializeCriticalSection(&g.lock);
    QueryPerformanceFrequency(&g.qpc_freq);
    g.started_us = util_now_unix_us();
    util_unix_us_to_iso_local(g.started_us, g.started_iso, sizeof(g.started_iso));
    g.running = 1;
    g.stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);

    if (!cfg->dry_run && !util_is_elevated()) {
        fprintf(stderr, "usbpcap_worker: serve requires an elevated (administrator) process.\n"
                        "  Start it from an elevated terminal, or from a scheduled task with \"Run with highest privileges\".\n"
                        "  Clients (devices/arm/start/stop...) run without elevation.\n");
        return EXIT_NEED_ELEVATION;
    }
    if (cfg->dry_run) devices_fill_dry_run(&g.devs);
    else {
        devices_enumerate(&g.devs);
        if (g.devs.hub_count == 0) {
            fprintf(stderr, "usbpcap_worker: no \\\\.\\USBPcapN interface found. Is the official USBPcap driver installed (and the PC rebooted)?\n");
            return EXIT_FAILED;
        }
    }
    if (!util_mkdirs(cfg->output_root)) {
        fprintf(stderr, "usbpcap_worker: cannot create output root (%lu)\n", GetLastError());
        return EXIT_FAILED;
    }
    if (!make_pipe_security(&sa, err, sizeof(err))) {
        fprintf(stderr, "usbpcap_worker: %s\n", err);
        return EXIT_FAILED;
    }

    refresher = CreateThread(NULL, 0, refresh_thread, NULL, 0, NULL);
    util_wide_to_utf8(cfg->output_root, root_utf8, sizeof(root_utf8));

    while (InterlockedCompareExchange(&g.running, 1, 1)) {
        HANDLE pipe = CreateNamedPipeA(cfg->pipe_name,
                                       PIPE_ACCESS_DUPLEX | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
                                       PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                       PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, &sa);
        BOOL connected;
        if (pipe == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            if (first && (e == ERROR_ACCESS_DENIED || e == ERROR_PIPE_BUSY))
                fprintf(stderr, "usbpcap_worker: pipe %s is already in use (another worker running?)\n", cfg->pipe_name);
            else
                fprintf(stderr, "usbpcap_worker: CreateNamedPipe failed (%lu)\n", e);
            rc = EXIT_FAILED;
            break;
        }
        if (first) {
            printf("%s %s listening on %s (%d USBPcap interface%s%s) output-root=%s\n", TOOL_NAME, TOOL_VERSION,
                   cfg->pipe_name, g.devs.hub_count, g.devs.hub_count == 1 ? "" : "s",
                   cfg->dry_run ? ", dry-run" : "", root_utf8);
            fflush(stdout);
            first = 0;
        }
        connected = ConnectNamedPipe(pipe, NULL) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (!InterlockedCompareExchange(&g.running, 1, 1)) {
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
            break;
        }
        if (connected) {
            HANDLE th;
            InterlockedIncrement(&g.active_conns);
            th = CreateThread(NULL, 0, connection_thread, pipe, 0, NULL);
            if (th) CloseHandle(th);
            else { InterlockedDecrement(&g.active_conns); CloseHandle(pipe); }
        } else {
            CloseHandle(pipe);
        }
    }

    InterlockedExchange(&g.running, 0);
    SetEvent(g.stop_event);
    for (i = 0; i < 300 && InterlockedCompareExchange(&g.active_conns, 0, 0) > 0; ++i) Sleep(50);
    if (refresher) {
        WaitForSingleObject(refresher, 5000);
        CloseHandle(refresher);
    }
    EnterCriticalSection(&g.lock);
    for (i = 1; i <= DEV_MAX_HUBS; ++i) {
        if (g.hubs[i]) {
            capture_close(g.hubs[i]);
            free(g.hubs[i]);
            g.hubs[i] = NULL;
        }
    }
    for (i = 0; i < MAX_SESSIONS; ++i) free(g.sessions[i].marks);
    devices_free(&g.devs);
    LeaveCriticalSection(&g.lock);
    LocalFree(sa.lpSecurityDescriptor);
    printf("%s stopped\n", TOOL_NAME);
    fflush(stdout);
    return rc;
}
