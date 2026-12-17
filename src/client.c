/* SPDX-License-Identifier: BSD-2-Clause */
#include "client.h"

#include <stdlib.h>
#include <string.h>

#define MAX_RESPONSE (16u * 1024u * 1024u)

int client_transact(const char *pipe_name, const char *request, char **response,
                    DWORD timeout_ms, DWORD *win32_error)
{
    HANDLE h = INVALID_HANDLE_VALUE;
    DWORD mode = PIPE_READMODE_MESSAGE, written = 0;
    ULONGLONG deadline = GetTickCount64() + timeout_ms;
    char *buf = NULL;
    size_t len = 0, cap = 65536;

    *response = NULL;
    *win32_error = 0;
    for (;;) {
        h = CreateFileA(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) break;
        *win32_error = GetLastError();
        if (*win32_error != ERROR_PIPE_BUSY) return 0;
        if (GetTickCount64() >= deadline) { *win32_error = ERROR_SEM_TIMEOUT; return 0; }
        WaitNamedPipeA(pipe_name, 100);
    }
    if (!SetNamedPipeHandleState(h, &mode, NULL, NULL)) goto fail;
    if (!WriteFile(h, request, (DWORD)strlen(request), &written, NULL)) goto fail;

    buf = (char *)malloc(cap + 1);
    if (!buf) { SetLastError(ERROR_OUTOFMEMORY); goto fail; }
    for (;;) {
        DWORD got = 0;
        BOOL ok = ReadFile(h, buf + len, (DWORD)(cap - len), &got, NULL);
        len += got;
        if (ok) break;
        if (GetLastError() != ERROR_MORE_DATA || cap >= MAX_RESPONSE) goto fail;
        {
            char *nb = (char *)realloc(buf, cap * 2 + 1);
            if (!nb) { SetLastError(ERROR_OUTOFMEMORY); goto fail; }
            buf = nb;
            cap *= 2;
        }
    }
    buf[len] = '\0';
    CloseHandle(h);
    *response = buf;
    return 1;

fail:
    *win32_error = GetLastError();
    free(buf);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return 0;
}
