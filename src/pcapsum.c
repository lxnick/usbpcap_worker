/* SPDX-License-Identifier: BSD-2-Clause */
#include "pcapsum.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pcapio.h"
#include "util.h"

/* USBPCAP_BUFFER_PACKET_HEADER (packed): headerLen 0, irpId 2, status 10,
 * function 14, info 16, bus 17, device 19, endpoint 21, transfer 22,
 * dataLength 23; control transfers append stage at 27. */
#define UP_MIN_HDR 27u
#define UP_INFO_PDO_TO_FDO 0x01
#define XFER_ISOCH 0
#define XFER_INTERRUPT 1
#define XFER_CONTROL 2
#define XFER_BULK 3
#define XFER_IRP_INFO 0xFE
#define XFER_UNKNOWN 0xFF
#define STAGE_SETUP 0
#define STAGE_COMPLETE 3

#define MAX_EP_STATS 256
#define MAX_REQ_KINDS 128
#define MAX_PENDING 1024
#define MAX_MARKS 64

typedef struct {
    uint16_t addr;
    uint8_t ep, xfer;
    uint64_t submissions, completions, data_completions, data_bytes, error_completions;
    uint64_t last_data_us, max_gap_us;
    int have_data;
} ep_stat;

typedef struct {
    uint16_t addr;
    uint64_t records, first_us, last_us;
} addr_stat;

typedef struct {
    uint8_t bm, breq;
    uint64_t count, errors;
} req_kind;

typedef struct {
    uint64_t t_us;
    uint16_t addr;
    uint8_t setup[8];
    uint32_t out_len;
    int completed;
    uint32_t status;
    uint32_t in_len;
    uint64_t done_us;
    unsigned char data_out[PCAPSUM_CONTROL_DATA_MAX];
    unsigned data_out_n;
    unsigned char data_in[PCAPSUM_CONTROL_DATA_MAX];
    unsigned data_in_n;
} ctl_event;

typedef struct {
    uint64_t t_us;
    uint16_t addr;
    uint8_t ep;
    uint16_t function;
    uint32_t status;
} pipe_event;

typedef struct {
    uint64_t irp;
    int event;      /* index into ctl events or -1 */
    int kind;       /* index into req kinds or -1 */
    uint64_t t_us;
    int used;
} pending_ctl;

typedef struct {
    const pcapsum_opts *o;
    uint64_t records, matched, first_us, last_us;
    ep_stat eps[MAX_EP_STATS];
    int n_eps;
    uint64_t ep_overflow;
    addr_stat addrs[128];
    int n_addrs;
    req_kind kinds[MAX_REQ_KINDS];
    int n_kinds;
    ctl_event *ctl;
    unsigned n_ctl;
    int ctl_truncated;
    pipe_event *pipe;
    unsigned n_pipe;
    int pipe_truncated;
    pending_ctl pending[MAX_PENDING];
    unsigned pending_next;
    uint64_t malformed;
} sum_state;

void pcapsum_opts_default(pcapsum_opts *o)
{
    o->max_events = PCAPSUM_DEFAULT_EVENTS;
    o->include_control_data = 0;
    o->address = -1;
}

const char *pcapsum_request_name(unsigned bm, unsigned req)
{
    unsigned type = (bm >> 5) & 3u;
    if (type == 0) {
        switch (req) {
        case 0: return "GET_STATUS";
        case 1: return "CLEAR_FEATURE";
        case 3: return "SET_FEATURE";
        case 5: return "SET_ADDRESS";
        case 6: return "GET_DESCRIPTOR";
        case 7: return "SET_DESCRIPTOR";
        case 8: return "GET_CONFIGURATION";
        case 9: return "SET_CONFIGURATION";
        case 10: return "GET_INTERFACE";
        case 11: return "SET_INTERFACE";
        case 12: return "SYNCH_FRAME";
        default: return "STANDARD_REQUEST";
        }
    }
    if (type == 1) {
        switch (req) { /* HID 1.11 and CDC PSTN names; the class is not decoded */
        case 0x01: return "GET_REPORT";
        case 0x02: return "GET_IDLE";
        case 0x03: return "GET_PROTOCOL";
        case 0x09: return "SET_REPORT";
        case 0x0A: return "SET_IDLE";
        case 0x0B: return "SET_PROTOCOL";
        case 0x20: return "SET_LINE_CODING";
        case 0x21: return "GET_LINE_CODING";
        case 0x22: return "SET_CONTROL_LINE_STATE";
        case 0x23: return "SEND_BREAK";
        default: return "CLASS_REQUEST";
        }
    }
    if (type == 2) return "VENDOR_REQUEST";
    return "RESERVED_REQUEST";
}

const char *pcapsum_urb_function_name(unsigned f)
{
    switch (f) {
    case 0x0000: return "SELECT_CONFIGURATION";
    case 0x0001: return "SELECT_INTERFACE";
    case 0x0002: return "ABORT_PIPE";
    case 0x0008: return "CONTROL_TRANSFER";
    case 0x0009: return "BULK_OR_INTERRUPT_TRANSFER";
    case 0x000A: return "ISOCH_TRANSFER";
    case 0x000B: return "GET_DESCRIPTOR_FROM_DEVICE";
    case 0x001E: return "SYNC_RESET_PIPE_AND_CLEAR_STALL";
    case 0x0028: return "GET_DESCRIPTOR_FROM_INTERFACE";
    case 0x002A: return "GET_MS_FEATURE_DESCRIPTOR";
    case 0x0030: return "SYNC_RESET_PIPE";
    case 0x0031: return "SYNC_CLEAR_STALL";
    case 0x0032: return "CONTROL_TRANSFER_EX";
    default: return NULL;
    }
}

static const char *xfer_name(unsigned x)
{
    switch (x) {
    case XFER_ISOCH: return "isochronous";
    case XFER_INTERRUPT: return "interrupt";
    case XFER_CONTROL: return "control";
    case XFER_BULK: return "bulk";
    case XFER_IRP_INFO: return "irp_info";
    default: return "unknown";
    }
}

static const char *descriptor_name(unsigned t)
{
    switch (t) {
    case 0x01: return "DEVICE";
    case 0x02: return "CONFIGURATION";
    case 0x03: return "STRING";
    case 0x04: return "INTERFACE";
    case 0x05: return "ENDPOINT";
    case 0x06: return "DEVICE_QUALIFIER";
    case 0x07: return "OTHER_SPEED_CONFIGURATION";
    case 0x0F: return "BOS";
    case 0x21: return "HID";
    case 0x22: return "HID_REPORT";
    case 0x23: return "HID_PHYSICAL";
    default: return NULL;
    }
}

static void request_detail(const uint8_t s[8], char *out, size_t cap)
{
    unsigned bm = s[0], req = s[1], wValue = s[2] | (s[3] << 8);
    unsigned type = (bm >> 5) & 3u;
    out[0] = '\0';
    if (type == 0 && req == 6) {
        const char *n = descriptor_name(wValue >> 8);
        if (n) snprintf(out, cap, "%s index %u", n, wValue & 0xFFu);
        else snprintf(out, cap, "descriptor type 0x%02X index %u", wValue >> 8, wValue & 0xFFu);
    } else if (type == 0 && req == 5) {
        snprintf(out, cap, "address %u", wValue);
    } else if (type == 0 && req == 9) {
        snprintf(out, cap, "configuration %u", wValue);
    } else if (type == 0 && req == 11) {
        snprintf(out, cap, "alternate setting %u", wValue);
    } else if (type == 1 && (req == 0x01 || req == 0x09)) {
        static const char *rt[] = { "reserved", "input", "output", "feature" };
        unsigned t = wValue >> 8;
        snprintf(out, cap, "%s report id 0x%02X", t < 4 ? rt[t] : "unknown", wValue & 0xFFu);
    } else if (type == 1 && req == 0x0A) {
        snprintf(out, cap, "duration %u ms report id 0x%02X", (wValue >> 8) * 4u, wValue & 0xFFu);
    }
}

static addr_stat *addr_slot(sum_state *st, uint16_t addr, uint64_t ts)
{
    int i;
    for (i = 0; i < st->n_addrs; ++i) if (st->addrs[i].addr == addr) return &st->addrs[i];
    if (st->n_addrs >= (int)(sizeof(st->addrs) / sizeof(st->addrs[0]))) return NULL;
    st->addrs[st->n_addrs].addr = addr;
    st->addrs[st->n_addrs].first_us = ts;
    return &st->addrs[st->n_addrs++];
}

static ep_stat *ep_slot(sum_state *st, uint16_t addr, uint8_t ep, uint8_t xfer)
{
    int i;
    for (i = 0; i < st->n_eps; ++i)
        if (st->eps[i].addr == addr && st->eps[i].ep == ep && st->eps[i].xfer == xfer) return &st->eps[i];
    if (st->n_eps >= MAX_EP_STATS) return NULL;
    memset(&st->eps[st->n_eps], 0, sizeof(ep_stat));
    st->eps[st->n_eps].addr = addr;
    st->eps[st->n_eps].ep = ep;
    st->eps[st->n_eps].xfer = xfer;
    return &st->eps[st->n_eps++];
}

static int kind_slot(sum_state *st, uint8_t bm, uint8_t req)
{
    int i;
    for (i = 0; i < st->n_kinds; ++i) if (st->kinds[i].bm == bm && st->kinds[i].breq == req) return i;
    if (st->n_kinds >= MAX_REQ_KINDS) return -1;
    st->kinds[st->n_kinds].bm = bm;
    st->kinds[st->n_kinds].breq = req;
    st->kinds[st->n_kinds].count = 0;
    st->kinds[st->n_kinds].errors = 0;
    return st->n_kinds++;
}

static void copy_capped(unsigned char *dst, unsigned *n, const unsigned char *src, uint32_t len)
{
    *n = len > PCAPSUM_CONTROL_DATA_MAX ? PCAPSUM_CONTROL_DATA_MAX : len;
    if (*n) memcpy(dst, src, *n);
}

static void on_rec(void *ctx, const unsigned char *rec, uint32_t len)
{
    sum_state *st = (sum_state *)ctx;
    const unsigned char *h = rec + PCAP_REC_HDR_LEN;
    uint32_t caplen = len - PCAP_REC_HDR_LEN, data_len, status;
    uint16_t hl, function, addr;
    uint64_t irp, ts = pcap_rec_ts_us(rec);
    uint8_t info, ep, xfer;
    const unsigned char *data;
    uint32_t avail;
    ep_stat *es;
    addr_stat *as;
    int completion;

    st->records++;
    if (caplen < UP_MIN_HDR) { st->malformed++; return; }
    memcpy(&hl, h, 2);
    if (hl < UP_MIN_HDR || hl > caplen) { st->malformed++; return; }
    memcpy(&irp, h + 2, 8);
    memcpy(&status, h + 10, 4);
    memcpy(&function, h + 14, 2);
    info = h[16];
    memcpy(&addr, h + 19, 2);
    ep = h[21];
    xfer = h[22];
    memcpy(&data_len, h + 23, 4);
    data = h + hl;
    avail = caplen - hl;               /* bytes actually captured (snaplen) */
    if (data_len < avail) avail = data_len;
    completion = (info & UP_INFO_PDO_TO_FDO) != 0;

    if (st->o->address >= 0 && addr != (uint16_t)st->o->address) return;
    st->matched++;
    if (st->matched == 1 || ts < st->first_us) st->first_us = ts;
    if (ts > st->last_us) st->last_us = ts;
    as = addr_slot(st, addr, ts);
    if (as) {
        as->records++;
        if (ts < as->first_us) as->first_us = ts;
        if (ts > as->last_us) as->last_us = ts;
    }

    es = ep_slot(st, addr, ep, xfer);
    if (!es) st->ep_overflow++;
    else {
        if (completion) {
            es->completions++;
            if (status != 0) es->error_completions++;
        } else {
            es->submissions++;
        }
        if (xfer != XFER_CONTROL && data_len > 0 && ((ep & 0x80) ? completion : !completion)) {
            es->data_completions++;
            es->data_bytes += data_len;
            if (es->have_data && ts > es->last_data_us && ts - es->last_data_us > es->max_gap_us)
                es->max_gap_us = ts - es->last_data_us;
            es->last_data_us = ts;
            es->have_data = 1;
        }
    }

    if ((xfer == XFER_IRP_INFO || xfer == XFER_UNKNOWN) && !completion) {
        if (st->n_pipe < st->o->max_events) {
            pipe_event *pe = &st->pipe[st->n_pipe++];
            pe->t_us = ts;
            pe->addr = addr;
            pe->ep = ep;
            pe->function = function;
            pe->status = status;
        } else {
            st->pipe_truncated = 1;
        }
        return;
    }
    if (xfer != XFER_CONTROL || hl < UP_MIN_HDR + 1) return;

    {
        uint8_t stage = h[27];
        unsigned i;
        if (stage == STAGE_SETUP && !completion && avail >= 8) {
            pending_ctl *p = &st->pending[st->pending_next++ % MAX_PENDING];
            int kind = kind_slot(st, data[0], data[1]);
            if (kind >= 0) st->kinds[kind].count++;
            p->used = 1;
            p->irp = irp;
            p->kind = kind;
            p->t_us = ts;
            p->event = -1;
            if (st->n_ctl < st->o->max_events) {
                ctl_event *e = &st->ctl[st->n_ctl];
                memset(e, 0, sizeof(*e));
                e->t_us = ts;
                e->addr = addr;
                memcpy(e->setup, data, 8);
                e->out_len = data_len - 8;
                if (st->o->include_control_data) copy_capped(e->data_out, &e->data_out_n, data + 8, avail - 8);
                p->event = (int)st->n_ctl++;
            } else {
                st->ctl_truncated = 1;
            }
        } else if (completion) {
            for (i = 0; i < MAX_PENDING; ++i) {
                pending_ctl *p = &st->pending[i];
                if (!p->used || p->irp != irp) continue;
                p->used = 0;
                if (status != 0 && p->kind >= 0) st->kinds[p->kind].errors++;
                if (p->event >= 0) {
                    ctl_event *e = &st->ctl[p->event];
                    e->completed = 1;
                    e->status = status;
                    e->done_us = ts;
                    e->in_len = data_len;
                    if (st->o->include_control_data) copy_capped(e->data_in, &e->data_in_n, data, avail);
                }
                break;
            }
        }
    }
}

static void put_hex(jw *w, const char *key, const unsigned char *d, unsigned n)
{
    char buf[PCAPSUM_CONTROL_DATA_MAX * 2 + 1];
    unsigned i;
    for (i = 0; i < n; ++i) snprintf(buf + i * 2, 3, "%02x", d[i]);
    buf[n * 2] = '\0';
    jw_str(w, key, buf);
}

static double rel_ms(uint64_t t, uint64_t ref)
{
    return ((double)(int64_t)(t - ref)) / 1000.0;
}

static void put_ms(jw *w, const char *key, double ms)
{
    /* microsecond resolution; avoid 17-digit noise */
    char tmp[48];
    snprintf(tmp, sizeof(tmp), "%.3f", ms);
    jw_raw(w, key, tmp);
}

typedef struct {
    int have;
    uint64_t start_us;
    int n_marks;
    uint64_t mark_us[MAX_MARKS];
    char *mark_text[MAX_MARKS];
    char session_id[80];
} sidecar;

static void sidecar_load(const wchar_t *pcap_path, sidecar *sc)
{
    wchar_t path[MAX_PATH];
    const wchar_t *slash;
    HANDLE h;
    LARGE_INTEGER size;
    char *buf = NULL;
    DWORD got = 0;
    json_value *v = NULL;
    long long start = 0;

    memset(sc, 0, sizeof(*sc));
    slash = wcsrchr(pcap_path, L'\\');
    if (!slash || (size_t)(slash - pcap_path) + 14 >= MAX_PATH) return;
    wmemcpy(path, pcap_path, (size_t)(slash - pcap_path) + 1);
    wcscpy(path + (slash - pcap_path) + 1, L"session.json");
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0 || size.QuadPart > (1 << 20)) { CloseHandle(h); return; }
    buf = (char *)malloc((size_t)size.QuadPart + 1);
    if (buf && ReadFile(h, buf, (DWORD)size.QuadPart, &got, NULL)) {
        buf[got] = '\0';
        v = json_parse(buf, got, NULL, 0);
    }
    CloseHandle(h);
    free(buf);
    if (!v) return;
    if (json_get_int(v, "start_unix_us", &start) == 1 && start > 0) {
        const json_value *marks = json_get(v, "marks"), *m;
        const char *sid = json_get_str(v, "session_id");
        sc->have = 1;
        sc->start_us = (uint64_t)start;
        if (sid) snprintf(sc->session_id, sizeof(sc->session_id), "%s", sid);
        if (marks && marks->type == JSON_ARRAY) {
            for (m = marks->child; m && sc->n_marks < MAX_MARKS; m = m->next) {
                long long us = 0;
                const char *text = json_get_str(m, "text");
                if (json_get_int(m, "unix_us", &us) != 1) continue;
                sc->mark_us[sc->n_marks] = (uint64_t)us;
                sc->mark_text[sc->n_marks] = _strdup(text ? text : "");
                sc->n_marks++;
            }
        }
    }
    json_free(v);
}

static void sidecar_free(sidecar *sc)
{
    int i;
    for (i = 0; i < sc->n_marks; ++i) free(sc->mark_text[i]);
}

static void emit(jw *w, const char *key, const wchar_t *pcap_path, const sum_state *st, const sidecar *sc)
{
    uint64_t ref = sc->have ? sc->start_us : st->first_us;
    char tmp[MAX_PATH * 3], detail[96];
    int i;
    unsigned k;

    jw_obj_begin(w, key);
    util_wide_to_utf8(pcap_path, tmp, sizeof(tmp));
    jw_str(w, "pcap", tmp);
    if (sc->have && sc->session_id[0]) jw_str(w, "session_id", sc->session_id);
    jw_str(w, "time_reference", sc->have ? "session_start" : "first_record");
    jw_uint(w, "reference_unix_us", ref);
    util_unix_us_to_iso_local(ref, tmp, sizeof(tmp));
    jw_str(w, "reference_system_time", tmp);
    jw_uint(w, "records", st->records);
    if (st->o->address >= 0) jw_int(w, "address_filter", st->o->address);
    else jw_null(w, "address_filter");
    jw_uint(w, "records_matched", st->matched);
    jw_uint(w, "malformed_records", st->malformed);
    if (st->matched) {
        put_ms(w, "first_ms", rel_ms(st->first_us, ref));
        put_ms(w, "last_ms", rel_ms(st->last_us, ref));
        put_ms(w, "duration_ms", (double)(st->last_us - st->first_us) / 1000.0);
    }

    jw_arr_begin(w, "addresses");
    for (i = 0; i < st->n_addrs; ++i) {
        const addr_stat *a = &st->addrs[i];
        jw_obj_begin(w, NULL);
        jw_int(w, "address", a->addr);
        jw_uint(w, "records", a->records);
        put_ms(w, "first_ms", rel_ms(a->first_us, ref));
        put_ms(w, "last_ms", rel_ms(a->last_us, ref));
        jw_obj_end(w);
    }
    jw_arr_end(w);

    jw_arr_begin(w, "endpoints");
    for (i = 0; i < st->n_eps; ++i) {
        const ep_stat *e = &st->eps[i];
        jw_obj_begin(w, NULL);
        jw_int(w, "address", e->addr);
        snprintf(tmp, sizeof(tmp), "0x%02X", e->ep);
        jw_str(w, "endpoint", tmp);
        jw_str(w, "direction", (e->ep & 0x80) ? "in" : "out");
        jw_str(w, "transfer", xfer_name(e->xfer));
        jw_uint(w, "submissions", e->submissions);
        jw_uint(w, "completions", e->completions);
        jw_uint(w, "error_completions", e->error_completions);
        if (e->xfer != XFER_CONTROL && e->xfer != XFER_IRP_INFO && e->xfer != XFER_UNKNOWN) {
            jw_uint(w, "data_transfers", e->data_completions);
            jw_uint(w, "data_bytes", e->data_bytes);
            if (e->data_completions > 1) put_ms(w, "max_gap_ms", (double)e->max_gap_us / 1000.0);
        }
        jw_obj_end(w);
    }
    jw_arr_end(w);
    if (st->ep_overflow) jw_uint(w, "endpoint_records_not_tabulated", st->ep_overflow);

    jw_arr_begin(w, "control_request_counts");
    for (i = 0; i < st->n_kinds; ++i) {
        const req_kind *q = &st->kinds[i];
        jw_obj_begin(w, NULL);
        jw_str(w, "request", pcapsum_request_name(q->bm, q->breq));
        snprintf(tmp, sizeof(tmp), "0x%02X", q->bm);
        jw_str(w, "bmRequestType", tmp);
        jw_int(w, "bRequest", q->breq);
        jw_uint(w, "count", q->count);
        jw_uint(w, "failed", q->errors);
        jw_obj_end(w);
    }
    jw_arr_end(w);

    jw_arr_begin(w, "control_requests");
    for (k = 0; k < st->n_ctl; ++k) {
        const ctl_event *e = &st->ctl[k];
        unsigned bm = e->setup[0];
        jw_obj_begin(w, NULL);
        put_ms(w, "t_ms", rel_ms(e->t_us, ref));
        jw_int(w, "address", e->addr);
        jw_str(w, "request", pcapsum_request_name(bm, e->setup[1]));
        snprintf(tmp, sizeof(tmp), "0x%02X", bm);
        jw_str(w, "bmRequestType", tmp);
        jw_int(w, "bRequest", e->setup[1]);
        snprintf(tmp, sizeof(tmp), "0x%04X", e->setup[2] | (e->setup[3] << 8));
        jw_str(w, "wValue", tmp);
        jw_int(w, "wIndex", e->setup[4] | (e->setup[5] << 8));
        jw_int(w, "wLength", e->setup[6] | (e->setup[7] << 8));
        request_detail(e->setup, detail, sizeof(detail));
        if (detail[0]) jw_str(w, "detail", detail);
        jw_str(w, "direction", (bm & 0x80) ? "in" : "out");
        if (!(bm & 0x80)) jw_uint(w, "out_length", e->out_len);
        if (st->o->include_control_data && e->data_out_n) put_hex(w, "out_data_hex", e->data_out, e->data_out_n);
        jw_bool(w, "completed", e->completed);
        if (e->completed) {
            snprintf(tmp, sizeof(tmp), "0x%08X", e->status);
            jw_str(w, "usbd_status", tmp);
            jw_bool(w, "success", e->status == 0);
            if (bm & 0x80) jw_uint(w, "in_length", e->in_len);
            if (st->o->include_control_data && e->data_in_n) put_hex(w, "in_data_hex", e->data_in, e->data_in_n);
            put_ms(w, "latency_ms", (double)(e->done_us - e->t_us) / 1000.0);
        }
        jw_obj_end(w);
    }
    jw_arr_end(w);
    jw_bool(w, "control_requests_truncated", st->ctl_truncated);

    jw_arr_begin(w, "pipe_events");
    for (k = 0; k < st->n_pipe; ++k) {
        const pipe_event *p = &st->pipe[k];
        const char *fn = pcapsum_urb_function_name(p->function);
        jw_obj_begin(w, NULL);
        put_ms(w, "t_ms", rel_ms(p->t_us, ref));
        jw_int(w, "address", p->addr);
        snprintf(tmp, sizeof(tmp), "0x%02X", p->ep);
        jw_str(w, "endpoint", tmp);
        if (fn) jw_str(w, "function", fn);
        else {
            snprintf(tmp, sizeof(tmp), "URB_FUNCTION_0x%04X", p->function);
            jw_str(w, "function", tmp);
        }
        jw_obj_end(w);
    }
    jw_arr_end(w);
    jw_bool(w, "pipe_events_truncated", st->pipe_truncated);

    jw_arr_begin(w, "marks");
    for (i = 0; i < sc->n_marks; ++i) {
        jw_obj_begin(w, NULL);
        put_ms(w, "t_ms", rel_ms(sc->mark_us[i], ref));
        jw_str(w, "text", sc->mark_text[i]);
        jw_obj_end(w);
    }
    jw_arr_end(w);

    jw_arr_begin(w, "notes");
    jw_str(w, NULL, "t_ms is milliseconds relative to time_reference (negative = pre-roll).");
    jw_str(w, NULL, "Class request names assume HID or CDC; the interface class is not decoded.");
    jw_str(w, NULL, "Interrupt, bulk and isochronous payloads are never included.");
    jw_arr_end(w);
    jw_obj_end(w);
}

int pcapsum_write(jw *w, const char *key, const wchar_t *pcap_path, const pcapsum_opts *o,
                  char *err, size_t errcap)
{
    HANDLE h;
    pcap_stream ps;
    sum_state *st;
    sidecar sc;
    unsigned char *buf;
    int ok = 1;

    if (o->max_events < 1 || o->max_events > PCAPSUM_MAX_EVENTS) {
        snprintf(err, errcap, "max_events must be 1..%d", PCAPSUM_MAX_EVENTS);
        return 0;
    }
    h = CreateFileW(pcap_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        snprintf(err, errcap, "cannot open pcap (win32 error %lu)", GetLastError());
        return 0;
    }
    st = (sum_state *)calloc(1, sizeof(*st));
    buf = (unsigned char *)malloc(1u << 20);
    if (st) {
        st->o = o;
        st->ctl = (ctl_event *)calloc(o->max_events, sizeof(ctl_event));
        st->pipe = (pipe_event *)calloc(o->max_events, sizeof(pipe_event));
    }
    if (!st || !buf || !st->ctl || !st->pipe) {
        snprintf(err, errcap, "out of memory");
        ok = 0;
        goto done_nops;
    }
    ps_init(&ps);
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, buf, 1u << 20, &got, NULL)) {
            snprintf(err, errcap, "read failed (win32 error %lu)", GetLastError());
            ok = 0;
            break;
        }
        if (got == 0) break;
        if (!ps_feed(&ps, buf, got, on_rec, st)) {
            snprintf(err, errcap, "not a valid DLT_USBPCAP pcap: %s", ps.errmsg);
            ok = 0;
            break;
        }
    }
    if (ok && !ps.have_header) {
        snprintf(err, errcap, "not a valid DLT_USBPCAP pcap: file too short");
        ok = 0;
    }
    if (ok && ps.len != 0) {
        /* trailing partial record: the file was truncated; still summarise */
        st->malformed++;
    }
    ps_free(&ps);
    if (ok) {
        sidecar_load(pcap_path, &sc);
        emit(w, key, pcap_path, st, &sc);
        sidecar_free(&sc);
    }
done_nops:
    CloseHandle(h);
    if (st) { free(st->ctl); free(st->pipe); }
    free(st);
    free(buf);
    return ok;
}
