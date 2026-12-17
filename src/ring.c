/* SPDX-License-Identifier: BSD-2-Clause */
#include "ring.h"

#include <stdlib.h>
#include <string.h>

void ring_init(ring *r, size_t max_bytes, unsigned retain_s)
{
    memset(r, 0, sizeof(*r));
    InitializeSRWLock(&r->lock);
    r->max_bytes = max_bytes;
    r->retain_us = (uint64_t)retain_s * 1000000ULL;
}

void ring_destroy(ring *r)
{
    size_t i;
    AcquireSRWLockExclusive(&r->lock);
    for (i = 0; i < r->count; ++i) free(r->a[(r->head + i) % r->cap].rec);
    free(r->a);
    r->a = NULL;
    r->cap = r->count = r->head = r->bytes = 0;
    ReleaseSRWLockExclusive(&r->lock);
}

static void evict_oldest(ring *r)
{
    ring_entry *e = &r->a[r->head];
    r->bytes -= e->len;
    if (e->ts_us > r->newest_evicted_ts) r->newest_evicted_ts = e->ts_us;
    free(e->rec);
    e->rec = NULL;
    r->head = (r->head + 1) % r->cap;
    r->count--;
    r->evicted_records++;
}

static int grow(ring *r)
{
    size_t nc = r->cap ? r->cap * 2 : 4096;
    ring_entry *na = (ring_entry *)malloc(nc * sizeof(ring_entry));
    size_t i;
    if (!na) return 0;
    for (i = 0; i < r->count; ++i) na[i] = r->a[(r->head + i) % r->cap];
    free(r->a);
    r->a = na;
    r->cap = nc;
    r->head = 0;
    return 1;
}

int ring_push(ring *r, const unsigned char *rec, uint32_t len, uint64_t ts_us, uint16_t addr)
{
    unsigned char *copy;
    ring_entry *e;

    if (len > r->max_bytes) return 0;
    copy = (unsigned char *)malloc(len);
    if (!copy) {
        AcquireSRWLockExclusive(&r->lock);
        r->alloc_failures++;
        ReleaseSRWLockExclusive(&r->lock);
        return 0;
    }
    memcpy(copy, rec, len);

    AcquireSRWLockExclusive(&r->lock);
    while (r->count && r->bytes + len > r->max_bytes) evict_oldest(r);
    if (r->retain_us) {
        while (r->count && r->a[r->head].ts_us + r->retain_us < ts_us) evict_oldest(r);
    }
    if (r->count == r->cap && !grow(r)) {
        r->alloc_failures++;
        ReleaseSRWLockExclusive(&r->lock);
        free(copy);
        return 0;
    }
    e = &r->a[(r->head + r->count) % r->cap];
    e->ts_us = ts_us;
    e->addr = addr;
    e->len = len;
    e->rec = copy;
    r->count++;
    r->bytes += len;
    r->total_records++;
    r->total_bytes += len;
    ReleaseSRWLockExclusive(&r->lock);
    return 1;
}

int ring_collect(ring *r, uint64_t t0, uint64_t t1, const unsigned char *addrset, ring_slice *out)
{
    size_t i, n = 0, bytes = 0, off = 0;

    memset(out, 0, sizeof(*out));
    AcquireSRWLockShared(&r->lock);
    out->newest_evicted_ts = r->newest_evicted_ts;
    if (r->count) out->oldest_held_ts = r->a[r->head].ts_us;
    for (i = 0; i < r->count; ++i) {
        const ring_entry *e = &r->a[(r->head + i) % r->cap];
        if (e->ts_us < t0 || e->ts_us > t1) continue;
        if (addrset && (e->addr > 127 || !addrset[e->addr])) continue;
        n++;
        bytes += e->len;
    }
    if (n == 0) {
        ReleaseSRWLockShared(&r->lock);
        return 1;
    }
    out->data = (unsigned char *)malloc(bytes);
    out->entries = (ring_entry *)malloc(n * sizeof(ring_entry));
    if (!out->data || !out->entries) {
        ReleaseSRWLockShared(&r->lock);
        ring_slice_free(out);
        return 0;
    }
    for (i = 0; i < r->count; ++i) {
        const ring_entry *e = &r->a[(r->head + i) % r->cap];
        if (e->ts_us < t0 || e->ts_us > t1) continue;
        if (addrset && (e->addr > 127 || !addrset[e->addr])) continue;
        memcpy(out->data + off, e->rec, e->len);
        out->entries[out->count] = *e;
        out->entries[out->count].rec = out->data + off;
        out->count++;
        off += e->len;
    }
    out->data_len = off;
    ReleaseSRWLockShared(&r->lock);
    return 1;
}

void ring_slice_free(ring_slice *s)
{
    free(s->data);
    free(s->entries);
    memset(s, 0, sizeof(*s));
}

void ring_get_stats(ring *r, ring_stats *st)
{
    memset(st, 0, sizeof(*st));
    AcquireSRWLockShared(&r->lock);
    st->count = r->count;
    st->bytes = r->bytes;
    st->max_bytes = r->max_bytes;
    st->retain_us = r->retain_us;
    st->total_records = r->total_records;
    st->total_bytes = r->total_bytes;
    st->evicted_records = r->evicted_records;
    st->alloc_failures = r->alloc_failures;
    if (r->count) {
        st->oldest_ts = r->a[r->head].ts_us;
        st->newest_ts = r->a[(r->head + r->count - 1) % r->cap].ts_us;
    }
    ReleaseSRWLockShared(&r->lock);
}
