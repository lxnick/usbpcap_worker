/* SPDX-License-Identifier: BSD-2-Clause */
/* Offline unit tests: JSON, ring buffer, pcap stream parsing, pcap summary,
 * path checks. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "pcapio.h"
#include "pcapsum.h"
#include "ring.h"
#include "util.h"

static int g_failed = 0;
static int g_checks = 0;

#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static void test_json(void)
{
    char err[128];
    const char *doc = "{\"cmd\":\"arm\",\"vid\":\"046D\",\"hub\":2,\"follow_replug\":true,"
                      "\"text\":\"a\\\"b\\\\c\\n\\u00e9\\ud83d\\ude00\",\"arr\":[1,2,{\"x\":null}],\"neg\":-1.5e2}";
    json_value *v = json_parse(doc, strlen(doc), err, sizeof(err));
    long long n = 0;
    int b = 0;
    CHECK(v != NULL);
    if (!v) return;
    CHECK(strcmp(json_get_str(v, "cmd"), "arm") == 0);
    CHECK(json_get_int(v, "hub", &n) == 1 && n == 2);
    CHECK(json_get_bool(v, "follow_replug", &b) == 1 && b == 1);
    CHECK(json_get_int(v, "vid", &n) == -1);           /* string, not int */
    CHECK(json_get_int(v, "neg", &n) == 1 && n == -150);
    CHECK(json_get_int(v, "missing", &n) == 0);
    CHECK(strcmp(json_get_str(v, "text"), "a\"b\\c\n\xC3\xA9\xF0\x9F\x98\x80") == 0);
    json_free(v);

    /* negative / truncated / corrupt inputs */
    {
        static const char *bad[] = {
            "", "{", "{\"a\":}", "{\"a\":1,}", "[1,2", "\"abc", "{\"a\":\"\\x\"}", "{\"a\":01}",
            "{\"a\":1} x", "{\"a\":\"\\ud800\"}", "nul", "{\"a\":\"\x01\"}", "-", "1.", "{a:1}",
        };
        size_t i;
        for (i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
            json_value *x = json_parse(bad[i], strlen(bad[i]), err, sizeof(err));
            CHECK(x == NULL);
            if (x) { printf("  accepted bad input #%u: %s\n", (unsigned)i, bad[i]); json_free(x); }
        }
    }
    /* nesting limit */
    {
        char deep[200];
        int i;
        for (i = 0; i < 60; ++i) deep[i] = '[';
        for (i = 0; i < 60; ++i) deep[60 + i] = ']';
        deep[120] = '\0';
        CHECK(json_parse(deep, strlen(deep), err, sizeof(err)) == NULL);
    }

    /* writer round trip */
    {
        jw w;
        json_value *r;
        jw_init(&w);
        jw_obj_begin(&w, NULL);
        jw_str(&w, "s", "q\"\\\n\x01");
        jw_int(&w, "i", -42);
        jw_arr_begin(&w, "a");
        jw_int(&w, NULL, 1);
        jw_obj_begin(&w, NULL);
        jw_null(&w, "n");
        jw_obj_end(&w);
        jw_arr_end(&w);
        jw_bool(&w, "b", 0);
        jw_obj_end(&w);
        r = json_parse(jw_result(&w), strlen(jw_result(&w)), err, sizeof(err));
        CHECK(r != NULL);
        if (r) {
            CHECK(strcmp(json_get_str(r, "s"), "q\"\\\n\x01") == 0);
            CHECK(json_get_int(r, "i", &n) == 1 && n == -42);
            CHECK(json_get_bool(r, "b", &b) == 1 && b == 0);
            json_free(r);
        }
        jw_free(&w);
    }
}

/* build a USBPcap-like record */
static uint32_t make_rec(unsigned char *out, uint64_t ts_us, unsigned addr, unsigned payload)
{
    uint32_t v, len = 27 + payload;
    memset(out, 0, PCAP_REC_HDR_LEN + len);
    v = (uint32_t)(ts_us / 1000000u); memcpy(out, &v, 4);
    v = (uint32_t)(ts_us % 1000000u); memcpy(out + 4, &v, 4);
    memcpy(out + 8, &len, 4);
    memcpy(out + 12, &len, 4);
    out[PCAP_REC_HDR_LEN] = 27;
    out[USBPCAP_DEVICE_OFFSET] = (unsigned char)addr;
    return PCAP_REC_HDR_LEN + len;
}

static void test_ring(void)
{
    ring r;
    unsigned char rec[256];
    ring_slice s;
    unsigned char set6[128];
    int i;
    const uint64_t base = 1700000000000000ULL;

    /* size bound: each record 16+27+8 = 51 bytes, cap 51*10 */
    ring_init(&r, 51 * 10, 0);
    for (i = 0; i < 25; ++i) {
        uint32_t n = make_rec(rec, base + (uint64_t)i * 1000u, (i % 2) ? 6 : 3, 8);
        CHECK(ring_push(&r, rec, n, base + (uint64_t)i * 1000u, (uint16_t)((i % 2) ? 6 : 3)));
    }
    {
        ring_stats st;
        ring_get_stats(&r, &st);
        CHECK(st.count == 10);
        CHECK(st.evicted_records == 15);
        CHECK(st.oldest_ts == base + 15000u);
    }
    memset(set6, 0, sizeof(set6));
    set6[6] = 1;
    CHECK(ring_collect(&r, 0, UINT64_MAX, set6, &s));
    CHECK(s.count == 5);
    for (i = 0; i < (int)s.count; ++i) CHECK(s.entries[i].addr == 6);
    /* window started before the oldest held record -> evicted data overlaps */
    CHECK(s.newest_evicted_ts >= base);
    ring_slice_free(&s);
    /* time window */
    CHECK(ring_collect(&r, base + 20000u, base + 22000u, NULL, &s));
    CHECK(s.count == 3);
    ring_slice_free(&s);
    /* empty window */
    CHECK(ring_collect(&r, base + 900000u, base + 999999u, NULL, &s));
    CHECK(s.count == 0 && s.data == NULL);
    ring_slice_free(&s);
    /* oversize record rejected */
    CHECK(!ring_push(&r, rec, 51 * 11, base, 6));
    ring_destroy(&r);

    /* time bound: retain 1 s */
    ring_init(&r, 1u << 20, 1);
    for (i = 0; i < 30; ++i) {
        uint32_t n = make_rec(rec, base + (uint64_t)i * 100000u, 6, 8);
        ring_push(&r, rec, n, base + (uint64_t)i * 100000u, 6);
    }
    {
        ring_stats st;
        ring_get_stats(&r, &st);
        CHECK(st.newest_ts - st.oldest_ts <= 1000000u);
        CHECK(st.count == 11);
    }
    ring_destroy(&r);
}

typedef struct { int count; uint16_t last_addr; uint64_t last_ts; } cb_ctx;

static void count_cb(void *ctx, const unsigned char *rec, uint32_t len)
{
    cb_ctx *c = (cb_ctx *)ctx;
    c->count++;
    pcap_rec_device(rec, len, &c->last_addr);
    c->last_ts = pcap_rec_ts_us(rec);
}

static void test_pcap_stream(void)
{
    unsigned char stream[4096];
    size_t n = 0, i;
    pcap_stream ps;
    cb_ctx ctx;
    const uint64_t base = 1700000000123456ULL;

    pcap_make_global_header(stream, 65535);
    n = PCAP_GLOBAL_HDR_LEN;
    for (i = 0; i < 20; ++i) n += make_rec(stream + n, base + i, (unsigned)(i % 5) + 1, (unsigned)i);

    /* feed byte by byte: records split at every possible boundary */
    ps_init(&ps);
    memset(&ctx, 0, sizeof(ctx));
    for (i = 0; i < n; ++i) CHECK(ps_feed(&ps, stream + i, 1, count_cb, &ctx));
    CHECK(ctx.count == 20);
    CHECK(ctx.last_addr == 5);
    CHECK(ctx.last_ts == base + 19);
    CHECK(ps.len == 0);
    ps_free(&ps);

    /* one shot, truncated tail stays pending */
    ps_init(&ps);
    memset(&ctx, 0, sizeof(ctx));
    CHECK(ps_feed(&ps, stream, n - 3, count_cb, &ctx));
    CHECK(ctx.count == 19);
    CHECK(ps.len > 0);
    ps_free(&ps);

    /* bad magic */
    ps_init(&ps);
    stream[0] ^= 0xFF;
    CHECK(!ps_feed(&ps, stream, n, count_cb, &ctx));
    CHECK(ps.error);
    stream[0] ^= 0xFF;
    ps_free(&ps);

    /* wrong link type */
    ps_init(&ps);
    stream[20] = 1;
    CHECK(!ps_feed(&ps, stream, n, count_cb, &ctx));
    stream[20] = (unsigned char)PCAP_DLT_USBPCAP;
    ps_free(&ps);

    /* absurd record length */
    ps_init(&ps);
    {
        uint32_t huge = PCAP_MAX_RECORD + 1;
        unsigned char tmp[PCAP_GLOBAL_HDR_LEN + PCAP_REC_HDR_LEN];
        memcpy(tmp, stream, PCAP_GLOBAL_HDR_LEN);
        memset(tmp + PCAP_GLOBAL_HDR_LEN, 0, PCAP_REC_HDR_LEN);
        memcpy(tmp + PCAP_GLOBAL_HDR_LEN + 8, &huge, 4);
        CHECK(!ps_feed(&ps, tmp, sizeof(tmp), count_cb, &ctx));
    }
    ps_free(&ps);

    /* short record has no device field */
    {
        unsigned char tiny[PCAP_REC_HDR_LEN + 4];
        uint16_t a;
        memset(tiny, 0, sizeof(tiny));
        CHECK(!pcap_rec_device(tiny, sizeof(tiny), &a));
    }
}

static void test_util(void)
{
    unsigned v = 0;
    char buf[64];
    CHECK(util_parse_hex16("046D", &v) && v == 0x046D);
    CHECK(util_parse_hex16("0xc534", &v) && v == 0xC534);
    CHECK(!util_parse_hex16("12345", &v));
    CHECK(!util_parse_hex16("", &v));
    CHECK(!util_parse_hex16("12G4", &v));
    CHECK(util_path_under_root(L"C:\\data\\caps", L"C:\\data\\caps\\x\\y"));
    CHECK(util_path_under_root(L"C:\\data\\caps\\", L"c:\\DATA\\caps"));
    CHECK(!util_path_under_root(L"C:\\data\\caps", L"C:\\data\\caps2\\x"));
    CHECK(!util_path_under_root(L"C:\\data\\caps", L"C:\\data\\caps\\..\\other"));
    CHECK(!util_path_under_root(L"C:\\data\\caps", L"D:\\data\\caps"));
    util_sanitize_label("r01 replug/../x", buf, sizeof(buf));
    CHECK(strcmp(buf, "r01_replug____x") == 0);
    util_unix_us_to_iso_local(1700000000123456ULL, buf, sizeof(buf));
    CHECK(strlen(buf) == 32 && strstr(buf, ".123456") != NULL);
}

static void test_jw_value(void)
{
    const char *doc = "{\"id\":42,\"big\":1797484093995527,\"f\":1.5,\"s\":\"\\u65b7\\n\",\"a\":[true,null,{}]}";
    json_value *v = json_parse(doc, strlen(doc), NULL, 0), *back;
    jw w;
    long long n = 0;
    CHECK(v != NULL);
    if (!v) return;
    jw_init(&w);
    jw_value(&w, NULL, v);
    CHECK(jw_result(&w) != NULL);
    CHECK(strstr(jw_result(&w), "\"big\":1797484093995527") != NULL);   /* no exponent */
    CHECK(strstr(jw_result(&w), "\"id\":42,") != NULL);
    CHECK(strchr(jw_result(&w), '\n') == NULL);                         /* single line */
    back = json_parse(jw_result(&w), strlen(jw_result(&w)), NULL, 0);
    CHECK(back && json_get_int(back, "big", &n) == 1 && n == 1797484093995527LL);
    CHECK(back && strcmp(json_get_str(back, "s"), "\xE6\x96\xB7\n") == 0);
    json_free(back);
    jw_free(&w);
    json_free(v);
}

/* ---- synthetic DLT_USBPCAP file for the summary ---- */
static unsigned char *g_pc;
static size_t g_pclen;

static void pc_put(const void *p, size_t n)
{
    g_pc = (unsigned char *)realloc(g_pc, g_pclen + n);
    memcpy(g_pc + g_pclen, p, n);
    g_pclen += n;
}

/* stage < 0: no control stage byte */
static void pc_rec(uint64_t ts, uint64_t irp, uint32_t status, uint16_t fn, uint8_t info, uint16_t addr,
                   uint8_t ep, uint8_t xfer, int stage, const unsigned char *data, uint32_t n)
{
    unsigned char h[28];
    uint32_t v, hl = stage >= 0 ? 28 : 27;
    uint16_t hl16 = (uint16_t)hl, bus = 1;
    memset(h, 0, sizeof(h));
    memcpy(h, &hl16, 2);
    memcpy(h + 2, &irp, 8);
    memcpy(h + 10, &status, 4);
    memcpy(h + 14, &fn, 2);
    h[16] = info;
    memcpy(h + 17, &bus, 2);
    memcpy(h + 19, &addr, 2);
    h[21] = ep;
    h[22] = xfer;
    memcpy(h + 23, &n, 4);
    if (stage >= 0) h[27] = (unsigned char)stage;
    v = (uint32_t)(ts / 1000000u); pc_put(&v, 4);
    v = (uint32_t)(ts % 1000000u); pc_put(&v, 4);
    v = hl + n; pc_put(&v, 4); pc_put(&v, 4);
    pc_put(h, hl);
    if (n) pc_put(data, n);
}

static void test_pcapsum(void)
{
    static const unsigned char get_dev[8] = { 0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00 };
    static const unsigned char dev_desc[18] = { 0x12, 0x01, 0x00, 0x02 };
    static const unsigned char set_rep[10] = { 0x21, 0x09, 0x10, 0x02, 0x01, 0x00, 0x02, 0x00, 0xAB, 0xCD };
    static const unsigned char keys[8] = { 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x17, 0x28 };
    const uint64_t t0 = 1797484093000000ULL;
    unsigned char ghdr[PCAP_GLOBAL_HDR_LEN];
    wchar_t dir[MAX_PATH], path[MAX_PATH];
    char err[200];
    pcapsum_opts o;
    jw w;
    json_value *v;
    const json_value *arr, *e;
    long long n = 0;
    HANDLE h;
    DWORD wr = 0;

    CHECK(strcmp(pcapsum_request_name(0x80, 6), "GET_DESCRIPTOR") == 0);
    CHECK(strcmp(pcapsum_request_name(0x21, 9), "SET_REPORT") == 0);
    CHECK(strcmp(pcapsum_request_name(0xC0, 1), "VENDOR_REQUEST") == 0);
    CHECK(strcmp(pcapsum_urb_function_name(0x0002), "ABORT_PIPE") == 0);
    CHECK(pcapsum_urb_function_name(0x7777) == NULL);

    pcap_make_global_header(ghdr, 65535);
    g_pc = NULL; g_pclen = 0;
    pc_put(ghdr, sizeof(ghdr));
    pc_rec(t0 + 0, 1, 0, 0x000B, 0, 5, 0x80, 2, 0, get_dev, 8);              /* setup */
    pc_rec(t0 + 2000, 1, 0, 0x0008, 1, 5, 0x80, 2, 3, dev_desc, 18);         /* complete */
    pc_rec(t0 + 5000, 2, 0, 0x001B, 0, 5, 0x00, 2, 0, set_rep, 10);          /* never completes */
    pc_rec(t0 + 10000, 3, 0, 0x0009, 1, 5, 0x81, 1, -1, keys, 8);            /* interrupt IN */
    pc_rec(t0 + 30000, 4, 0, 0x0009, 1, 5, 0x81, 1, -1, keys, 8);
    pc_rec(t0 + 31000, 5, 0, 0x0002, 0, 5, 0x81, 0xFE, -1, NULL, 0);         /* ABORT_PIPE */
    pc_rec(t0 + 40000, 6, 0, 0x0009, 1, 7, 0x81, 1, -1, keys, 8);            /* other device */
    {   /* malformed: record too short for a USBPcap header */
        uint32_t v4 = (uint32_t)((t0 + 41000) / 1000000u), z = 4;
        unsigned char junk[4] = { 1, 2, 3, 4 };
        pc_put(&v4, 4); v4 = (uint32_t)((t0 + 41000) % 1000000u); pc_put(&v4, 4);
        pc_put(&z, 4); pc_put(&z, 4); pc_put(junk, 4);
    }

    GetTempPathW(MAX_PATH, dir);
    _snwprintf(path, MAX_PATH, L"%lsusbpcap_pcapsum_%lu.pcap", dir, GetCurrentProcessId());
    h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) { free(g_pc); return; }
    WriteFile(h, g_pc, (DWORD)g_pclen, &wr, NULL);
    CloseHandle(h);
    free(g_pc);

    pcapsum_opts_default(&o);
    o.include_control_data = 1;
    jw_init(&w);
    CHECK(pcapsum_write(&w, NULL, path, &o, err, sizeof(err)) == 1);
    CHECK(jw_result(&w) != NULL);
    /* interrupt payload bytes must never be emitted */
    CHECK(jw_result(&w) && strstr(jw_result(&w), "a1b2c3d4") == NULL);
    v = jw_result(&w) ? json_parse(jw_result(&w), strlen(jw_result(&w)), err, sizeof(err)) : NULL;
    jw_free(&w);
    CHECK(v != NULL);
    if (v) {
        CHECK(json_get_int(v, "records", &n) == 1 && n == 8);
        CHECK(json_get_int(v, "malformed_records", &n) == 1 && n == 1);
        CHECK(strcmp(json_get_str(v, "time_reference"), "first_record") == 0);
        arr = json_get(v, "control_requests");
        CHECK(arr && arr->type == JSON_ARRAY && arr->child && arr->child->next && !arr->child->next->next);
        if (arr && arr->child && arr->child->next) {
            int b = 0;
            e = arr->child;
            CHECK(strcmp(json_get_str(e, "request"), "GET_DESCRIPTOR") == 0);
            CHECK(strcmp(json_get_str(e, "detail"), "DEVICE index 0") == 0);
            CHECK(json_get_bool(e, "success", &b) == 1 && b == 1);
            CHECK(json_get_int(e, "in_length", &n) == 1 && n == 18);
            CHECK(strncmp(json_get_str(e, "in_data_hex"), "12010002", 8) == 0);
            e = arr->child->next;
            CHECK(strcmp(json_get_str(e, "request"), "SET_REPORT") == 0);
            CHECK(strcmp(json_get_str(e, "detail"), "output report id 0x10") == 0);
            CHECK(strcmp(json_get_str(e, "out_data_hex"), "abcd") == 0);
            CHECK(json_get_bool(e, "completed", &b) == 1 && b == 0);
        }
        arr = json_get(v, "pipe_events");
        CHECK(arr && arr->child && strcmp(json_get_str(arr->child, "function"), "ABORT_PIPE") == 0);
        arr = json_get(v, "endpoints");
        for (e = arr ? arr->child : NULL; e; e = e->next) {
            long long a = 0;
            const char *x = json_get_str(e, "transfer");
            json_get_int(e, "address", &a);
            if (a == 5 && x && strcmp(x, "interrupt") == 0) {
                const json_value *gap = json_get(e, "max_gap_ms");
                CHECK(json_get_int(e, "data_transfers", &n) == 1 && n == 2);
                CHECK(gap && gap->type == JSON_NUMBER && gap->num > 19.99 && gap->num < 20.01);
            }
        }
        json_free(v);
    }

    /* address filter, no control data, truncated event list */
    pcapsum_opts_default(&o);
    o.address = 7;
    jw_init(&w);
    CHECK(pcapsum_write(&w, NULL, path, &o, err, sizeof(err)) == 1);
    v = jw_result(&w) ? json_parse(jw_result(&w), strlen(jw_result(&w)), NULL, 0) : NULL;
    CHECK(v && json_get_int(v, "records_matched", &n) == 1 && n == 1);
    json_free(v);
    jw_free(&w);
    pcapsum_opts_default(&o);
    o.max_events = 1;
    jw_init(&w);
    CHECK(pcapsum_write(&w, NULL, path, &o, err, sizeof(err)) == 1);
    CHECK(jw_result(&w) && strstr(jw_result(&w), "\"control_requests_truncated\":true") != NULL);
    CHECK(jw_result(&w) && strstr(jw_result(&w), "_hex") == NULL);
    jw_free(&w);
    o.max_events = 0;
    jw_init(&w);
    CHECK(pcapsum_write(&w, NULL, path, &o, err, sizeof(err)) == 0);
    jw_free(&w);
    DeleteFileW(path);

    pcapsum_opts_default(&o);
    jw_init(&w);
    CHECK(pcapsum_write(&w, NULL, L"C:\\definitely\\missing\\x.pcap", &o, err, sizeof(err)) == 0);
    CHECK(jw_result(&w) && jw_result(&w)[0] == '\0');   /* nothing written on failure */
    jw_free(&w);
}

int main(void)
{
    test_json();
    test_ring();
    test_pcap_stream();
    test_jw_value();
    test_pcapsum();
    test_util();
    printf("unit tests: %d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
