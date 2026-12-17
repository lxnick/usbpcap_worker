/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef USBPCAP_WORKER_CLIENT_H
#define USBPCAP_WORKER_CLIENT_H

#include <windows.h>

/* Sends one JSON request to the worker and returns the malloc'ed response.
 * Returns 1 on success; on failure *win32_error explains why (worker not
 * running: ERROR_FILE_NOT_FOUND, busy beyond timeout: ERROR_SEM_TIMEOUT). */
int client_transact(const char *pipe_name, const char *request, char **response,
                    DWORD timeout_ms, DWORD *win32_error);

#endif
