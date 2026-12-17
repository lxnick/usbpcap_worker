/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef USBPCAP_WORKER_WORKER_H
#define USBPCAP_WORKER_WORKER_H

#include <windows.h>
#include <stdint.h>

#define TOOL_NAME        "usbpcap_worker"
#define TOOL_VERSION     "0.1.0"
#define DEFAULT_PIPE     "\\\\.\\pipe\\usbpcap_worker-v1"

/* exit codes (shared by client and server) */
#define EXIT_OK              0
#define EXIT_FAILED          1
#define EXIT_NOT_FOUND       2
#define EXIT_UNAVAILABLE     3
#define EXIT_NEED_ELEVATION  4

typedef struct {
    int dry_run;
    char pipe_name[128];
    wchar_t output_root[MAX_PATH];
    uint32_t snaplen;
    uint32_t kernel_buffer;
    unsigned refresh_ms;
} worker_config;

/* Runs the foreground worker until `shutdown`. Returns a process exit code. */
int worker_serve(const worker_config *cfg);

#endif
