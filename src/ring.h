/* SPDX-License-Identifier: BSD-2-Clause */
/* Time- and size-bounded in-memory store of pcap records (one per root hub). */
#ifndef USBPCAP_WORKER_RING_H
#define USBPCAP_WORKER_RING_H

#include <windows.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t ts_us;       /* record timestamp, unix microseconds */
    uint16_t addr;        /* USB device address from USBPcap header */
    uint32_t len;         /* bytes in rec (pcaprec_hdr_t + data) */
    unsigned char *rec;   /* owned copy */
} ring_entry;

typedef struct {
    SRWLOCK lock;
    ring_entry *a;
    size_t cap;           /* slots */
    size_t head;          /* index of oldest */
    size_t count;
    size_t bytes;         /* payload bytes currently held */
    size_t max_bytes;
    uint64_t retain_us;
    uint64_t total_records;
    uint64_t total_bytes;
    uint64_t evicted_records;
    uint64_t newest_evicted_ts; /* timestamp of the newest record ever evicted */
    uint64_t alloc_failures;
} ring;

/* Result of ring_collect: a contiguous copy of matching records */
typedef struct {
    unsigned char *data;   /* concatenated records (pcaprec_hdr_t + data) */
    size_t data_len;
    ring_entry *entries;   /* entries[i].rec points into data */
    size_t count;
    uint64_t oldest_held_ts; /* oldest record still held when collecting (0 = empty) */
    uint64_t newest_evicted_ts;
} ring_slice;

void ring_init(ring *r, size_t max_bytes, unsigned retain_s);
void ring_destroy(ring *r);
/* Copies rec. Evicts by size and by age (relative to ts_us). Returns 1 on success. */
int ring_push(ring *r, const unsigned char *rec, uint32_t len, uint64_t ts_us, uint16_t addr);
/* Collect records with t0 <= ts <= t1 whose address is set in addrset[128]
 * (addrset == NULL means all addresses). Returns 1 on success. */
int ring_collect(ring *r, uint64_t t0, uint64_t t1, const unsigned char *addrset, ring_slice *out);
void ring_slice_free(ring_slice *s);

typedef struct {
    size_t count;
    size_t bytes;
    size_t max_bytes;
    uint64_t retain_us;
    uint64_t total_records;
    uint64_t total_bytes;
    uint64_t evicted_records;
    uint64_t oldest_ts;
    uint64_t newest_ts;
    uint64_t alloc_failures;
} ring_stats;

void ring_get_stats(ring *r, ring_stats *st);

#endif
