/* SPDX-License-Identifier: BSD-2-Clause */
/* pcap stream parsing (driver -> records) and pcap file writing. */
#ifndef USBPCAP_WORKER_PCAPIO_H
#define USBPCAP_WORKER_PCAPIO_H

#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

#include "ring.h"

#define PCAP_MAGIC_US       0xA1B2C3D4u
#define PCAP_DLT_USBPCAP    249u
#define PCAP_GLOBAL_HDR_LEN 24u
#define PCAP_REC_HDR_LEN    16u
#define PCAP_MAX_RECORD     (16u * 1024u * 1024u)
/* Offset of USBPCAP_BUFFER_PACKET_HEADER.device inside a record
 * (16-byte pcap record header + 19 bytes into the USBPcap header). */
#define USBPCAP_DEVICE_OFFSET (PCAP_REC_HDR_LEN + 19u)

/* rec = pcap record header + packet data */
typedef void (*pcap_record_cb)(void *ctx, const unsigned char *rec, uint32_t len);

typedef struct {
    unsigned char *buf;
    size_t len;
    size_t cap;
    int have_header;
    uint32_t snaplen;
    uint32_t network;
    int error;
    char errmsg[96];
    uint64_t records;
} pcap_stream;

void ps_init(pcap_stream *ps);
void ps_free(pcap_stream *ps);
/* Feed raw bytes as read from \\.\USBPcapN. Calls cb for each complete
 * record. Returns 0 on a fatal stream error (see ps->errmsg). */
int ps_feed(pcap_stream *ps, const unsigned char *data, size_t n, pcap_record_cb cb, void *ctx);

uint64_t pcap_rec_ts_us(const unsigned char *rec);
/* Returns 1 and the device address if the record carries a USBPcap header. */
int pcap_rec_device(const unsigned char *rec, uint32_t len, uint16_t *addr);

/* Writes a pcap file (DLT_USBPCAP) with the given entries in order.
 * Returns 1 on success; *win32_error set on failure. */
int pcap_write_file(const wchar_t *path, uint32_t snaplen, const ring_entry *entries, size_t count,
                    unsigned long *win32_error);

/* Build the 24-byte global header. */
void pcap_make_global_header(unsigned char out[PCAP_GLOBAL_HDR_LEN], uint32_t snaplen);

#endif
