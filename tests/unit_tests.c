/* SPDX-License-Identifier: BSD-2-Clause */
/* Offline unit tests: JSON, ring buffer, pcap stream parsing, path checks. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "pcapio.h"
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

int main(void)
{
    test_json();
    test_ring();
    test_pcap_stream();
    test_util();
    printf("unit tests: %d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
