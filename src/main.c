/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * usbpcap_worker - persistent USB capture worker on top of the official
 * USBPcap driver.
 *
 *   usbpcap_worker serve [...]        elevated foreground worker
 *   usbpcap_worker <command> [...]    client (no elevation needed)
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client.h"
#include "devices.h"
#include "json.h"
#include "pcapsum.h"
#include "util.h"
#include "worker.h"

static void usage(FILE *f)
{
    fputs(TOOL_NAME " " TOOL_VERSION "\n"
          "\n"
          "Worker (elevated, foreground):\n"
          "  usbpcap_worker serve [--output-root DIR] [--snaplen N] [--kernel-buffer-mb N]\n"
          "                       [--refresh-ms N] [--pipe NAME] [--dry-run]\n"
          "\n"
          "Client (normal user):\n"
          "  usbpcap_worker status\n"
          "  usbpcap_worker devices [--vid HEX --pid HEX] [--local]\n"
          "  usbpcap_worker arm (--vid HEX --pid HEX | --hub N --addr N) [--follow-replug]\n"
          "                     [--buffer-mb N] [--retain-s N]\n"
          "  usbpcap_worker disarm (--target ID | --all)\n"
          "  usbpcap_worker start [--label TEXT] [--pre-roll-ms N] [--target ID]\n"
          "  usbpcap_worker mark --session ID --text TEXT\n"
          "  usbpcap_worker stop --session ID [--post-roll-ms N] [--out DIR]\n"
          "  usbpcap_worker snapshot [--last-s N] [--target ID] [--out DIR]\n"
          "  usbpcap_worker shutdown\n"
          "\n"
          "Offline (no worker needed):\n"
          "  usbpcap_worker summarize --pcap FILE [--address N] [--max-events N]\n"
          "                           [--include-control-data]   (JSON summary)\n"
          "  usbpcap_worker version\n"
          "\n"
          "Client options: --json (print the raw JSON response), --pipe NAME, --timeout-ms N\n"
          "Exit codes: 0 completed, 1 failed/invalid, 2 not found, 3 worker unavailable,\n"
          "            4 elevation required (serve only)\n", f);
}

/* CLI option -> JSON member and type */
typedef enum { T_STR, T_INT, T_BOOL, T_PATH } opt_type;
static const struct { const char *opt; const char *key; opt_type type; } OPTS[] = {
    { "--vid", "vid", T_STR },
    { "--pid", "pid", T_STR },
    { "--hub", "hub", T_INT },
    { "--addr", "addr", T_INT },
    { "--follow-replug", "follow_replug", T_BOOL },
    { "--buffer-mb", "buffer_mb", T_INT },
    { "--retain-s", "retain_s", T_INT },
    { "--target", "target", T_INT },
    { "--all", "all", T_BOOL },
    { "--label", "label", T_STR },
    { "--pre-roll-ms", "pre_roll_ms", T_INT },
    { "--post-roll-ms", "post_roll_ms", T_INT },
    { "--session", "session", T_STR },
    { "--text", "text", T_STR },
    { "--last-s", "last_s", T_INT },
    { "--out", "out", T_PATH },
};

static int is_integer(const char *s)
{
    if (*s == '-') s++;
    if (!*s) return 0;
    for (; *s; ++s) if (*s < '0' || *s > '9') return 0;
    return 1;
}

static int arg_utf8(const wchar_t *warg, char *out, int cap)
{
    return util_wide_to_utf8(warg, out, cap);
}

static void print_human(const char *cmd, const json_value *resp)
{
    const char *status = json_get_str(resp, "status");
    const char *message = json_get_str(resp, "message");
    const json_value *devs = json_get(resp, "devices");

    if (strcmp(cmd, "devices") == 0 && devs && devs->type == JSON_ARRAY) {
        const json_value *d;
        printf("%-4s %-5s %-9s %-6s %-9s %s\n", "HUB", "ADDR", "VID:PID", "SPEED", "PORT", "NAME");
        for (d = devs->child; d; d = d->next) {
            long long hub = 0, addr = 0;
            const char *vid = json_get_str(d, "vid"), *pid = json_get_str(d, "pid");
            const char *speed = json_get_str(d, "speed"), *port = json_get_str(d, "port_path");
            const char *name = json_get_str(d, "name");
            int is_hub = 0;
            json_get_int(d, "hub", &hub);
            json_get_int(d, "address", &addr);
            json_get_bool(d, "is_hub", &is_hub);
            printf("%-4lld %-5lld %s:%s %-6s %-9s %s%s\n", hub, addr, vid ? vid : "????", pid ? pid : "????",
                   speed ? speed : "", port ? port : "", is_hub ? "[hub] " : "", name ? name : "");
        }
    }
    printf("%s: %s\n", status ? status : "?", message ? message : "");
    if (strcmp(cmd, "start") == 0) {
        const char *sid = json_get_str(resp, "session_id");
        if (sid) printf("session_id: %s\n", sid);
    }
}

static int exit_for_status(const char *status)
{
    if (!status) return EXIT_FAILED;
    if (strcmp(status, "COMPLETED") == 0) return EXIT_OK;
    if (strcmp(status, "NOT_FOUND") == 0) return EXIT_NOT_FOUND;
    return EXIT_FAILED;
}

static int local_devices(int json, const char *vid_s, const char *pid_s)
{
    device_table t;
    unsigned vid = 0, pid = 0;
    int have = vid_s || pid_s, i, shown = 0;
    jw w;

    if (have && (!vid_s || !pid_s || !util_parse_hex16(vid_s, &vid) || !util_parse_hex16(pid_s, &pid))) {
        fprintf(stderr, "usbpcap_worker: --vid and --pid must both be 1-4 hex digits\n");
        return EXIT_FAILED;
    }
    devices_init(&t);
    devices_enumerate(&t);
    jw_init(&w);
    jw_obj_begin(&w, NULL);
    jw_int(&w, "schema_version", 1);
    jw_obj_begin(&w, "tool");
    jw_str(&w, "name", TOOL_NAME);
    jw_str(&w, "version", TOOL_VERSION);
    jw_obj_end(&w);
    jw_str(&w, "command", "devices");
    jw_bool(&w, "local", 1);
    jw_int(&w, "usbpcap_interfaces", t.hub_count);
    jw_arr_begin(&w, "devices");
    for (i = 0; i < t.count; ++i) {
        if (have && (t.items[i].vid != vid || t.items[i].pid != pid)) continue;
        devices_write_json(&w, NULL, &t.items[i]);
        shown++;
    }
    jw_arr_end(&w);
    if (t.hub_count == 0) {
        jw_str(&w, "status", "FAILED");
        jw_str(&w, "message", "no \\\\.\\USBPcapN interface found; is the USBPcap driver installed?");
    } else if (have && shown == 0) {
        jw_str(&w, "status", "NOT_FOUND");
        jw_str(&w, "message", "no device matches vid/pid");
    } else {
        char msg[64];
        snprintf(msg, sizeof(msg), "%d device(s)", shown);
        jw_str(&w, "status", "COMPLETED");
        jw_str(&w, "message", msg);
    }
    jw_obj_end(&w);
    devices_free(&t);

    if (!jw_result(&w)) { jw_free(&w); return EXIT_FAILED; }
    {
        int rc;
        json_value *v = json_parse(jw_result(&w), strlen(jw_result(&w)), NULL, 0);
        if (json) printf("%s\n", jw_result(&w));
        else if (v) print_human("devices", v);
        rc = exit_for_status(v ? json_get_str(v, "status") : NULL);
        json_free(v);
        jw_free(&w);
        return rc;
    }
}

static int run_summarize(int argc, wchar_t **wargv)
{
    pcapsum_opts o;
    wchar_t path[MAX_PATH] = L"";
    char a[64], v[64], err[200];
    int i;
    jw w;

    pcapsum_opts_default(&o);
    for (i = 2; i < argc; ++i) {
        util_wide_to_utf8(wargv[i], a, sizeof(a));
        if (strcmp(a, "--include-control-data") == 0) { o.include_control_data = 1; continue; }
        if (strcmp(a, "--json") == 0) continue; /* output is always JSON */
        if (i + 1 >= argc) { fprintf(stderr, "usbpcap_worker: missing value for %s\n", a); return EXIT_FAILED; }
        if (strcmp(a, "--pcap") == 0) {
            if (!GetFullPathNameW(wargv[++i], MAX_PATH, path, NULL)) { fprintf(stderr, "usbpcap_worker: bad --pcap\n"); return EXIT_FAILED; }
            continue;
        }
        util_wide_to_utf8(wargv[++i], v, sizeof(v));
        if (!is_integer(v) || strlen(v) > 6) { fprintf(stderr, "usbpcap_worker: %s expects an integer\n", a); return EXIT_FAILED; }
        if (strcmp(a, "--address") == 0 && atoi(v) >= 0 && atoi(v) <= 127) o.address = atoi(v);
        else if (strcmp(a, "--max-events") == 0 && atoi(v) >= 1 && atoi(v) <= PCAPSUM_MAX_EVENTS) o.max_events = (unsigned)atoi(v);
        else { fprintf(stderr, "usbpcap_worker: bad option or value: %s %s\n", a, v); return EXIT_FAILED; }
    }
    if (!path[0]) { fprintf(stderr, "usbpcap_worker: summarize needs --pcap FILE\n"); return EXIT_FAILED; }
    jw_init(&w);
    if (!pcapsum_write(&w, NULL, path, &o, err, sizeof(err))) {
        jw_free(&w);
        fprintf(stderr, "usbpcap_worker: %s\n", err);
        return EXIT_FAILED;
    }
    printf("%s\n", jw_result(&w) ? jw_result(&w) : "{}");
    jw_free(&w);
    return EXIT_OK;
}

static int run_serve(int argc, wchar_t **wargv)
{
    worker_config cfg;
    int i;
    wchar_t local[MAX_PATH];

    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.pipe_name, sizeof(cfg.pipe_name), "%s", DEFAULT_PIPE);
    cfg.snaplen = 65535;
    cfg.kernel_buffer = 4u * 1024u * 1024u;
    cfg.refresh_ms = 1000;
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH) == 0) wcscpy(local, L"C:\\ProgramData");
    _snwprintf(cfg.output_root, MAX_PATH, L"%ls\\usbpcap_worker\\captures", local);
    cfg.output_root[MAX_PATH - 1] = L'\0';

    for (i = 2; i < argc; ++i) {
        char a[64], v[MAX_PATH * 3];
        arg_utf8(wargv[i], a, sizeof(a));
        if (strcmp(a, "--dry-run") == 0) { cfg.dry_run = 1; continue; }
        if (i + 1 >= argc) { fprintf(stderr, "usbpcap_worker: missing value for %s\n", a); return EXIT_FAILED; }
        arg_utf8(wargv[i + 1], v, sizeof(v));
        if (strcmp(a, "--output-root") == 0) {
            if (!GetFullPathNameW(wargv[++i], MAX_PATH, cfg.output_root, NULL)) { fprintf(stderr, "usbpcap_worker: bad --output-root\n"); return EXIT_FAILED; }
        } else if (strcmp(a, "--pipe") == 0) {
            if (strncmp(v, "\\\\.\\pipe\\", 9) != 0 || strlen(v) >= sizeof(cfg.pipe_name)) { fprintf(stderr, "usbpcap_worker: --pipe must start with \\\\.\\pipe\\\n"); return EXIT_FAILED; }
            snprintf(cfg.pipe_name, sizeof(cfg.pipe_name), "%s", v); ++i;
        } else if (strcmp(a, "--snaplen") == 0 && is_integer(v)) {
            long long n = atoll(v); ++i;
            if (n < 64 || n > 65535) { fprintf(stderr, "usbpcap_worker: --snaplen must be 64..65535\n"); return EXIT_FAILED; }
            cfg.snaplen = (uint32_t)n;
        } else if (strcmp(a, "--kernel-buffer-mb") == 0 && is_integer(v)) {
            long long n = atoll(v); ++i;
            if (n < 1 || n > 128) { fprintf(stderr, "usbpcap_worker: --kernel-buffer-mb must be 1..128\n"); return EXIT_FAILED; }
            cfg.kernel_buffer = (uint32_t)(n * 1024 * 1024);
        } else if (strcmp(a, "--refresh-ms") == 0 && is_integer(v)) {
            long long n = atoll(v); ++i;
            if (n < 100 || n > 60000) { fprintf(stderr, "usbpcap_worker: --refresh-ms must be 100..60000\n"); return EXIT_FAILED; }
            cfg.refresh_ms = (unsigned)n;
        } else {
            fprintf(stderr, "usbpcap_worker: unknown or invalid serve option: %s\n", a);
            return EXIT_FAILED;
        }
    }
    return worker_serve(&cfg);
}

int wmain(int argc, wchar_t **wargv)
{
    char cmd[32];
    char pipe[128];
    int json = 0, local = 0, i;
    DWORD timeout = 5000;
    jw req;
    const char *vid_s = NULL, *pid_s = NULL;
    char vid_buf[16] = "", pid_buf[16] = "";

    SetConsoleOutputCP(CP_UTF8);
    if (argc < 2) { usage(stderr); return EXIT_FAILED; }
    arg_utf8(wargv[1], cmd, sizeof(cmd));
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0) { usage(stdout); return EXIT_OK; }
    if (strcmp(cmd, "version") == 0 || strcmp(cmd, "--version") == 0) { puts(TOOL_VERSION); return EXIT_OK; }
    if (strcmp(cmd, "serve") == 0) return run_serve(argc, wargv);
    if (strcmp(cmd, "summarize") == 0) return run_summarize(argc, wargv);

    snprintf(pipe, sizeof(pipe), "%s", DEFAULT_PIPE);
    jw_init(&req);
    jw_obj_begin(&req, NULL);
    jw_str(&req, "cmd", cmd);
    for (i = 2; i < argc; ++i) {
        char a[64], v[MAX_PATH * 3];
        size_t k;
        int matched = 0;
        arg_utf8(wargv[i], a, sizeof(a));
        if (strcmp(a, "--json") == 0) { json = 1; continue; }
        if (strcmp(a, "--local") == 0) { local = 1; continue; }
        if (strcmp(a, "--pipe") == 0 || strcmp(a, "--timeout-ms") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "usbpcap_worker: missing value for %s\n", a); jw_free(&req); return EXIT_FAILED; }
            arg_utf8(wargv[++i], v, sizeof(v));
            if (a[2] == 'p') snprintf(pipe, sizeof(pipe), "%s", v);
            else if (is_integer(v) && atoll(v) > 0) timeout = (DWORD)atoll(v);
            else { fprintf(stderr, "usbpcap_worker: bad --timeout-ms\n"); jw_free(&req); return EXIT_FAILED; }
            continue;
        }
        for (k = 0; k < sizeof(OPTS) / sizeof(OPTS[0]); ++k) {
            if (strcmp(a, OPTS[k].opt) != 0) continue;
            matched = 1;
            if (OPTS[k].type == T_BOOL) { jw_bool(&req, OPTS[k].key, 1); break; }
            if (i + 1 >= argc) { fprintf(stderr, "usbpcap_worker: missing value for %s\n", a); jw_free(&req); return EXIT_FAILED; }
            ++i;
            if (OPTS[k].type == T_PATH) {
                /* resolve against the client's working directory */
                wchar_t full[MAX_PATH];
                if (!GetFullPathNameW(wargv[i], MAX_PATH, full, NULL)) { fprintf(stderr, "usbpcap_worker: bad path for %s\n", a); jw_free(&req); return EXIT_FAILED; }
                util_wide_to_utf8(full, v, sizeof(v));
            } else if (!arg_utf8(wargv[i], v, sizeof(v))) {
                fprintf(stderr, "usbpcap_worker: bad value for %s\n", a); jw_free(&req); return EXIT_FAILED;
            }
            if (OPTS[k].type == T_INT) {
                if (!is_integer(v) || strlen(v) > 15) { fprintf(stderr, "usbpcap_worker: %s expects an integer\n", a); jw_free(&req); return EXIT_FAILED; }
                jw_int(&req, OPTS[k].key, atoll(v));
            } else {
                jw_str(&req, OPTS[k].key, v);
                if (strcmp(OPTS[k].key, "vid") == 0) { snprintf(vid_buf, sizeof(vid_buf), "%s", v); vid_s = vid_buf; }
                if (strcmp(OPTS[k].key, "pid") == 0) { snprintf(pid_buf, sizeof(pid_buf), "%s", v); pid_s = pid_buf; }
            }
            break;
        }
        if (!matched) { fprintf(stderr, "usbpcap_worker: unknown option: %s\n", a); jw_free(&req); return EXIT_FAILED; }
    }
    jw_obj_end(&req);

    if (local) {
        jw_free(&req);
        if (strcmp(cmd, "devices") != 0) { fprintf(stderr, "usbpcap_worker: --local is only valid for devices\n"); return EXIT_FAILED; }
        return local_devices(json, vid_s, pid_s);
    }

    {
        char *resp = NULL;
        DWORD err = 0;
        json_value *v;
        int rc;
        if (!jw_result(&req)) { jw_free(&req); return EXIT_FAILED; }
        if (!client_transact(pipe, jw_result(&req), &resp, timeout, &err)) {
            jw_free(&req);
            if (json) {
                printf("{\"schema_version\":1,\"tool\":{\"name\":\"%s\",\"version\":\"%s\"},\"command\":\"%s\","
                       "\"status\":\"UNAVAILABLE\",\"message\":\"worker unavailable\",\"error\":{\"code\":\"WORKER_UNAVAILABLE\",\"win32_error\":%lu}}\n",
                       TOOL_NAME, TOOL_VERSION, cmd, err);
            } else {
                fprintf(stderr, "usbpcap_worker: worker unavailable on %s (win32 error %lu). Start it with: usbpcap_worker serve (elevated)\n", pipe, err);
            }
            return EXIT_UNAVAILABLE;
        }
        jw_free(&req);
        v = json_parse(resp, strlen(resp), NULL, 0);
        if (json) printf("%s\n", resp);
        else if (v) print_human(cmd, v);
        else printf("%s\n", resp);
        rc = exit_for_status(v ? json_get_str(v, "status") : NULL);
        json_free(v);
        free(resp);
        return rc;
    }
}
