/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * usbpcap_mcp - stdio MCP server (JSON-RPC 2.0, newline-delimited) that
 * forwards tool calls to a running usbpcap_worker over its named pipe.
 *
 * Runs with normal user rights and holds no capture state. It never starts,
 * elevates or shuts down the worker; the user starts the worker once from an
 * elevated terminal. stdout carries protocol messages only; diagnostics go to
 * stderr.
 */
#include <windows.h>
#include <shlobj.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "client.h"
#include "json.h"
#include "pcapsum.h"
#include "util.h"
#include "worker.h"

#define MCP_NAME          "usbpcap_mcp"
#define MAX_LINE          (8u * 1024u * 1024u)
#define FALLBACK_PROTOCOL "2025-06-18"

static const char *SUPPORTED_PROTOCOLS[] = { "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05" };

static struct {
    char pipe[128];
    DWORD timeout_ms;
    char protocol[32];
    HANDLE out;
} g;

/* ------------------------------------------------------------------ */
/* tool table                                                          */

typedef enum { A_STR, A_INT, A_BOOL } arg_type;

typedef struct {
    const char *name;     /* MCP argument name */
    const char *wire;     /* worker request member */
    arg_type type;
    const char *schema;   /* JSON schema fragment for this property */
} tool_arg;

typedef struct {
    const char *name;
    const char *title;
    const char *worker_cmd;   /* NULL = handled locally */
    int read_only;
    int idempotent;
    const char *description;
    const char *required;     /* raw JSON array or NULL */
    tool_arg args[8];
} tool_def;

#define S_HEX "{\"type\":\"string\",\"pattern\":\"^(0[xX])?[0-9A-Fa-f]{1,4}$\""
#define S_SESSION "{\"type\":\"string\",\"description\":\"session_id returned by usb_start or usb_snapshot\"}"

static const tool_def TOOLS[] = {
    { "usb_status", "Worker status", "status", 1, 1,
      "Report whether the elevated usbpcap_worker is running, its output root, the root hubs being captured "
      "(ring buffer fill, errors), armed targets and open sessions. Call this first.",
      NULL, { { 0 } } },
    { "usb_list_devices", "List USB devices", "devices", 1, 1,
      "List USB devices on the USBPcap root hubs (hub, address, VID:PID, speed, port path, name). "
      "Optionally filter by vid+pid. Use it to find the device under test before usb_arm.",
      NULL,
      { { "vid", "vid", A_STR, S_HEX ",\"description\":\"vendor id in hex, e.g. 046D\"}" },
        { "pid", "pid", A_STR, S_HEX ",\"description\":\"product id in hex, e.g. C534\"}" }, { 0 } } },
    { "usb_arm", "Arm a capture target", "arm", 0, 1,
      "Start continuous capture of ONE device into the worker's ring buffer. Identify it by vid+pid or by "
      "hub+address. Everything the device sends is recorded, including keystrokes if it is a keyboard: only "
      "arm the device under test the user asked for, never keyboards or unrelated devices. Use follow_replug "
      "when the test re-plugs or resets the device. Capture starts at arm, so arm a few seconds before usb_start "
      "if a pre-roll is wanted. Fails with DRIVER_ERROR if Wireshark/USBPcapCMD is capturing the same root hub.",
      NULL,
      { { "vid", "vid", A_STR, S_HEX ",\"description\":\"vendor id in hex\"}" },
        { "pid", "pid", A_STR, S_HEX ",\"description\":\"product id in hex\"}" },
        { "hub", "hub", A_INT, "{\"type\":\"integer\",\"minimum\":1,\"description\":\"USBPcap root hub number (with address)\"}" },
        { "address", "addr", A_INT, "{\"type\":\"integer\",\"minimum\":1,\"maximum\":127,\"description\":\"USB device address (with hub)\"}" },
        { "follow_replug", "follow_replug", A_BOOL, "{\"type\":\"boolean\",\"description\":\"keep capturing when the device re-enumerates at a new address\"}" },
        { "buffer_mb", "buffer_mb", A_INT, "{\"type\":\"integer\",\"minimum\":1,\"maximum\":1024,\"description\":\"ring buffer size (default 64)\"}" },
        { "retain_s", "retain_s", A_INT, "{\"type\":\"integer\",\"minimum\":1,\"maximum\":3600,\"description\":\"ring buffer time window (default 60)\"}" },
        { 0 } } },
    { "usb_disarm", "Disarm a capture target", "disarm", 0, 1,
      "Stop capturing a target (target_id from usb_arm) or all targets. Fails with CONFLICT while a session uses it. "
      "Disarm when the test is finished.",
      NULL,
      { { "target_id", "target", A_INT, "{\"type\":\"integer\",\"minimum\":1}" },
        { "all", "all", A_BOOL, "{\"type\":\"boolean\",\"description\":\"disarm every target\"}" }, { 0 } } },
    { "usb_start", "Start a capture session", "start", 0, 0,
      "Mark the start of a test window (takes well under 1 ms). Returns session_id. Packets from pre_roll_ms "
      "before this call are included when usb_stop slices the window. Requires an armed target.",
      NULL,
      { { "label", "label", A_STR, "{\"type\":\"string\",\"maxLength\":48,\"description\":\"short test label, [A-Za-z0-9_-]\"}" },
        { "pre_roll_ms", "pre_roll_ms", A_INT, "{\"type\":\"integer\",\"minimum\":0,\"maximum\":3600000,\"description\":\"default 2000\"}" },
        { "target_id", "target", A_INT, "{\"type\":\"integer\",\"minimum\":1,\"description\":\"limit the session to one target\"}" },
        { 0 } } },
    { "usb_mark", "Add a timeline mark", "mark", 0, 0,
      "Add a timestamped text mark to an open session (e.g. 'power cut', 'sent SET_REPORT').",
      "[\"session_id\",\"text\"]",
      { { "session_id", "session", A_STR, S_SESSION },
        { "text", "text", A_STR, "{\"type\":\"string\",\"maxLength\":200}" }, { 0 } } },
    { "usb_stop", "Stop a session and save evidence", "stop", 0, 0,
      "Close a session: waits post_roll_ms, then writes capture.pcap and session.json under the worker output "
      "root and returns their paths and the session record. Use usb_summarize to inspect the result.",
      "[\"session_id\"]",
      { { "session_id", "session", A_STR, S_SESSION },
        { "post_roll_ms", "post_roll_ms", A_INT, "{\"type\":\"integer\",\"minimum\":0,\"maximum\":10000,\"description\":\"default 500\"}" },
        { 0 } } },
    { "usb_snapshot", "Save the last seconds", "snapshot", 0, 0,
      "Save the last last_s seconds of the ring buffer as capture.pcap + session.json without a start/stop "
      "session (e.g. after an unexpected failure). Requires an armed target.",
      NULL,
      { { "last_s", "last_s", A_INT, "{\"type\":\"integer\",\"minimum\":1,\"maximum\":3600,\"description\":\"default 10\"}" },
        { "target_id", "target", A_INT, "{\"type\":\"integer\",\"minimum\":1}" }, { 0 } } },
    { "usb_summarize", "Summarize a capture", NULL, 1, 1,
      "Summarize a saved capture: per-endpoint counts, decoded control requests (GET_DESCRIPTOR, SET_REPORT, ...) "
      "with status and latency, pipe events (ABORT_PIPE on unplug) and session marks, with times relative to the "
      "session start. Interrupt/bulk payloads are never returned; control-transfer data only with "
      "include_control_data. Give session_id (preferred) or a pcap path inside the worker output root.",
      NULL,
      { { "session_id", NULL, A_STR, S_SESSION },
        { "pcap", NULL, A_STR, "{\"type\":\"string\",\"description\":\"path to a .pcap inside the worker output root\"}" },
        { "address", NULL, A_INT, "{\"type\":\"integer\",\"minimum\":0,\"maximum\":127,\"description\":\"only this device address\"}" },
        { "max_events", NULL, A_INT, "{\"type\":\"integer\",\"minimum\":1,\"maximum\":2000,\"description\":\"per event list, default 200\"}" },
        { "include_control_data", NULL, A_BOOL, "{\"type\":\"boolean\",\"description\":\"include control-transfer data as hex (max 64 bytes each), default false\"}" },
        { 0 } } },
};
#define N_TOOLS (sizeof(TOOLS) / sizeof(TOOLS[0]))

static const char *INSTRUCTIONS =
    "usbpcap_mcp controls usbpcap_worker, an elevated USB capture service on this Windows PC (official USBPcap "
    "driver). The user starts the worker once from an elevated terminal (usbpcap_worker\\run.cmd serve); never "
    "try to start, elevate or stop it yourself. If a tool reports the worker is unavailable, ask the user to "
    "start it. Typical flow: usb_status -> usb_list_devices -> usb_arm (the device under test only; arm records "
    "everything it sends, including keystrokes for keyboards) -> usb_start -> perform the test -> usb_mark for "
    "notable moments -> usb_stop -> usb_summarize -> usb_disarm when done. Captures are evidence files: they "
    "are never overwritten. USBPcap does not see the address-0 phase of enumeration.";

/* ------------------------------------------------------------------ */
/* output                                                              */

static void send_line(const char *json)
{
    size_t n = strlen(json);
    DWORD w = 0;
    char *line = (char *)malloc(n + 1);
    if (!line) return;
    memcpy(line, json, n);
    line[n] = '\n';
    WriteFile(g.out, line, (DWORD)(n + 1), &w, NULL);
    free(line);
}

static void begin_response(jw *w, const json_value *id)
{
    jw_init(w);
    jw_obj_begin(w, NULL);
    jw_str(w, "jsonrpc", "2.0");
    jw_value(w, "id", id);
}

static void send_error(const json_value *id, int code, const char *message)
{
    jw w;
    begin_response(&w, id);
    jw_obj_begin(&w, "error");
    jw_int(&w, "code", code);
    jw_str(&w, "message", message);
    jw_obj_end(&w);
    jw_obj_end(&w);
    if (jw_result(&w)) send_line(jw_result(&w));
    jw_free(&w);
}

static int protocol_at_least(const char *v)
{
    return strcmp(g.protocol, v) >= 0; /* ISO dates compare lexically */
}

/* ------------------------------------------------------------------ */
/* methods                                                             */

static void do_initialize(const json_value *id, const json_value *params)
{
    const char *want = params ? json_get_str(params, "protocolVersion") : NULL;
    size_t i;
    jw w;

    snprintf(g.protocol, sizeof(g.protocol), "%s", FALLBACK_PROTOCOL);
    for (i = 0; want && i < sizeof(SUPPORTED_PROTOCOLS) / sizeof(SUPPORTED_PROTOCOLS[0]); ++i)
        if (strcmp(want, SUPPORTED_PROTOCOLS[i]) == 0) snprintf(g.protocol, sizeof(g.protocol), "%s", want);

    begin_response(&w, id);
    jw_obj_begin(&w, "result");
    jw_str(&w, "protocolVersion", g.protocol);
    jw_obj_begin(&w, "capabilities");
    jw_obj_begin(&w, "tools");
    jw_bool(&w, "listChanged", 0);
    jw_obj_end(&w);
    jw_obj_end(&w);
    jw_obj_begin(&w, "serverInfo");
    jw_str(&w, "name", MCP_NAME);
    jw_str(&w, "version", TOOL_VERSION);
    jw_obj_end(&w);
    jw_str(&w, "instructions", INSTRUCTIONS);
    jw_obj_end(&w);
    jw_obj_end(&w);
    if (jw_result(&w)) send_line(jw_result(&w));
    jw_free(&w);
}

static void do_tools_list(const json_value *id)
{
    size_t i, k;
    jw w;
    begin_response(&w, id);
    jw_obj_begin(&w, "result");
    jw_arr_begin(&w, "tools");
    for (i = 0; i < N_TOOLS; ++i) {
        const tool_def *t = &TOOLS[i];
        jw_obj_begin(&w, NULL);
        jw_str(&w, "name", t->name);
        if (protocol_at_least("2025-06-18")) jw_str(&w, "title", t->title);
        jw_str(&w, "description", t->description);
        jw_obj_begin(&w, "inputSchema");
        jw_str(&w, "type", "object");
        jw_obj_begin(&w, "properties");
        for (k = 0; t->args[k].name; ++k) jw_raw(&w, t->args[k].name, t->args[k].schema);
        jw_obj_end(&w);
        if (t->required) jw_raw(&w, "required", t->required);
        jw_bool(&w, "additionalProperties", 0);
        jw_obj_end(&w);
        if (protocol_at_least("2025-03-26")) {
            jw_obj_begin(&w, "annotations");
            jw_str(&w, "title", t->title);
            jw_bool(&w, "readOnlyHint", t->read_only);
            if (!t->read_only) jw_bool(&w, "destructiveHint", 0);
            jw_bool(&w, "idempotentHint", t->idempotent);
            jw_bool(&w, "openWorldHint", 0);
            jw_obj_end(&w);
        }
        jw_obj_end(&w);
    }
    jw_arr_end(&w);
    jw_obj_end(&w);
    jw_obj_end(&w);
    if (jw_result(&w)) send_line(jw_result(&w));
    jw_free(&w);
}

/* Sends a tools/call result. `payload` is a complete JSON object (worker
 * response or local result) or NULL; `text` is used when payload is NULL. */
static void send_tool_result(const json_value *id, int is_error, const json_value *payload, const char *text)
{
    jw w, body;
    const char *body_text = text;

    jw_init(&body);
    if (payload) {
        jw_value(&body, NULL, payload);
        body_text = jw_result(&body);
    }
    begin_response(&w, id);
    jw_obj_begin(&w, "result");
    jw_arr_begin(&w, "content");
    jw_obj_begin(&w, NULL);
    jw_str(&w, "type", "text");
    jw_str(&w, "text", body_text ? body_text : "out of memory");
    jw_obj_end(&w);
    jw_arr_end(&w);
    if (payload && payload->type == JSON_OBJECT && protocol_at_least("2025-06-18"))
        jw_value(&w, "structuredContent", payload);
    jw_bool(&w, "isError", is_error);
    jw_obj_end(&w);
    jw_obj_end(&w);
    if (jw_result(&w)) send_line(jw_result(&w));
    jw_free(&w);
    jw_free(&body);
}

static void tool_error_text(const json_value *id, const char *fmt, const char *a, const char *b)
{
    char msg[512];
    snprintf(msg, sizeof(msg), fmt, a ? a : "", b ? b : "");
    send_tool_result(id, 1, NULL, msg);
}

static void worker_unavailable(const json_value *id, DWORD err)
{
    char msg[600];
    snprintf(msg, sizeof(msg),
             "usbpcap_worker is not reachable on %s (win32 error %lu%s). Ask the user to start it in an elevated "
             "terminal: usbpcap_worker\\run.cmd serve. Do not try to start or elevate it yourself.",
             g.pipe, err, err == ERROR_ACCESS_DENIED ? ": access denied - the worker was started by another user" : "");
    send_tool_result(id, 1, NULL, msg);
}

/* Validates arguments against the tool's table. Returns 1 when valid;
 * otherwise sends an isError result and returns 0. */
static int check_args(const json_value *id, const tool_def *t, const json_value *args)
{
    const json_value *a;
    size_t k;
    if (args && args->type != JSON_OBJECT) { send_tool_result(id, 1, NULL, "arguments must be an object"); return 0; }
    for (a = args ? args->child : NULL; a; a = a->next) {
        const tool_arg *def = NULL;
        for (k = 0; t->args[k].name; ++k) if (strcmp(t->args[k].name, a->key) == 0) { def = &t->args[k]; break; }
        if (!def) { tool_error_text(id, "unknown argument '%s' for %s", a->key, t->name); return 0; }
        if ((def->type == A_STR && a->type != JSON_STRING) ||
            (def->type == A_BOOL && a->type != JSON_BOOL) ||
            (def->type == A_INT && (a->type != JSON_NUMBER || fabs(a->num) > 9.0e15 || a->num != floor(a->num)))) {
            tool_error_text(id, "argument '%s' must be %s", a->key,
                            def->type == A_STR ? "a string" : def->type == A_BOOL ? "a boolean" : "an integer");
            return 0;
        }
    }
    if (t->required) {
        /* required is a small literal array: check each listed name */
        for (k = 0; t->args[k].name; ++k) {
            char quoted[64];
            snprintf(quoted, sizeof(quoted), "\"%s\"", t->args[k].name);
            if (strstr(t->required, quoted) && (!args || !json_get(args, t->args[k].name))) {
                tool_error_text(id, "missing required argument '%s'", t->args[k].name, NULL);
                return 0;
            }
        }
    }
    return 1;
}

static int transact(const char *request, json_value **resp, DWORD *err)
{
    char *raw = NULL;
    *resp = NULL;
    if (!client_transact(g.pipe, request, &raw, g.timeout_ms, err)) return 0;
    *resp = json_parse(raw, strlen(raw), NULL, 0);
    free(raw);
    if (!*resp || (*resp)->type != JSON_OBJECT) { json_free(*resp); *resp = NULL; *err = ERROR_INVALID_DATA; return 0; }
    return 1;
}

static void call_worker(const json_value *id, const tool_def *t, const json_value *args)
{
    jw req;
    const json_value *a;
    size_t k;
    json_value *resp = NULL;
    DWORD err = 0;
    const char *status;

    jw_init(&req);
    jw_obj_begin(&req, NULL);
    jw_str(&req, "cmd", t->worker_cmd);
    for (a = args ? args->child : NULL; a; a = a->next) {
        for (k = 0; t->args[k].name; ++k) {
            if (strcmp(t->args[k].name, a->key) == 0) { jw_value(&req, t->args[k].wire, a); break; }
        }
    }
    jw_obj_end(&req);
    if (!jw_result(&req)) { jw_free(&req); send_tool_result(id, 1, NULL, "out of memory"); return; }
    if (!transact(jw_result(&req), &resp, &err)) {
        jw_free(&req);
        if (err == ERROR_INVALID_DATA) send_tool_result(id, 1, NULL, "worker returned an invalid response");
        else worker_unavailable(id, err);
        return;
    }
    jw_free(&req);
    status = json_get_str(resp, "status");
    send_tool_result(id, !status || strcmp(status, "COMPLETED") != 0, resp, NULL);
    json_free(resp);
}

/* Output root: from the worker when it runs, else the worker default. */
static void output_root(wchar_t *root)
{
    json_value *resp = NULL;
    DWORD err = 0;
    root[0] = L'\0';
    if (transact("{\"cmd\":\"status\"}", &resp, &err)) {
        const json_value *wk = json_get(resp, "worker");
        const char *r = wk ? json_get_str(wk, "output_root") : NULL;
        if (r) util_utf8_to_wide(r, root, MAX_PATH);
        json_free(resp);
    }
    if (!root[0]) {
        wchar_t base[MAX_PATH];
        if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, base)))
            _snwprintf(root, MAX_PATH, L"%ls\\usbpcap_worker\\captures", base);
        root[MAX_PATH - 1] = L'\0';
    }
}

static int valid_session_id(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > 96) return 0;
    for (; *s; ++s)
        if (!((*s >= 'A' && *s <= 'Z') || (*s >= 'a' && *s <= 'z') || (*s >= '0' && *s <= '9') || *s == '-' || *s == '_'))
            return 0;
    return 1;
}

static void call_summarize(const json_value *id, const json_value *args)
{
    const char *sid = args ? json_get_str(args, "session_id") : NULL;
    const char *pcap = args ? json_get_str(args, "pcap") : NULL;
    long long v = 0;
    int b = 0;
    pcapsum_opts o;
    wchar_t root[MAX_PATH], path[MAX_PATH];
    char err[200];
    jw w;
    json_value *doc;

    pcapsum_opts_default(&o);
    if (args && json_get_int(args, "address", &v) == 1) o.address = (int)v;
    if (args && json_get_int(args, "max_events", &v) == 1) {
        if (v < 1 || v > PCAPSUM_MAX_EVENTS) { send_tool_result(id, 1, NULL, "max_events must be 1..2000"); return; }
        o.max_events = (unsigned)v;
    }
    if (args && json_get_bool(args, "include_control_data", &b) == 1) o.include_control_data = b;
    if (o.address > 127) { send_tool_result(id, 1, NULL, "address must be 0..127"); return; }
    if ((sid != NULL) == (pcap != NULL)) { send_tool_result(id, 1, NULL, "give exactly one of session_id or pcap"); return; }

    output_root(root);
    if (sid) {
        wchar_t wsid[128];
        if (!valid_session_id(sid)) { send_tool_result(id, 1, NULL, "session_id may contain only A-Z a-z 0-9 - _"); return; }
        util_utf8_to_wide(sid, wsid, 128);
        _snwprintf(path, MAX_PATH, L"%ls\\%ls\\capture.pcap", root, wsid);
        path[MAX_PATH - 1] = L'\0';
    } else {
        wchar_t raw[MAX_PATH];
        size_t n;
        if (!util_utf8_to_wide(pcap, raw, MAX_PATH) || !GetFullPathNameW(raw, MAX_PATH, path, NULL)) {
            send_tool_result(id, 1, NULL, "pcap is not a valid path");
            return;
        }
        n = wcslen(path);
        if (n < 5 || _wcsicmp(path + n - 5, L".pcap") != 0) { send_tool_result(id, 1, NULL, "pcap must be a .pcap file"); return; }
    }
    if (!util_path_under_root(root, path)) {
        char r8[MAX_PATH * 3];
        util_wide_to_utf8(root, r8, sizeof(r8));
        tool_error_text(id, "the capture must be inside the worker output root (%s)", r8, NULL);
        return;
    }

    jw_init(&w);
    if (!pcapsum_write(&w, NULL, path, &o, err, sizeof(err))) {
        jw_free(&w);
        tool_error_text(id, "cannot summarize: %s", err, NULL);
        return;
    }
    doc = jw_result(&w) ? json_parse(jw_result(&w), strlen(jw_result(&w)), NULL, 0) : NULL;
    jw_free(&w);
    if (!doc) { send_tool_result(id, 1, NULL, "internal error building summary"); return; }
    send_tool_result(id, 0, doc, NULL);
    json_free(doc);
}

static void do_tools_call(const json_value *id, const json_value *params)
{
    const char *name = params ? json_get_str(params, "name") : NULL;
    const json_value *args = params ? json_get(params, "arguments") : NULL;
    size_t i;
    if (!name) { send_error(id, -32602, "tools/call requires params.name"); return; }
    if (args && args->type == JSON_NULL) args = NULL;
    for (i = 0; i < N_TOOLS; ++i) {
        if (strcmp(TOOLS[i].name, name) != 0) continue;
        if (!check_args(id, &TOOLS[i], args)) return;
        if (TOOLS[i].worker_cmd) call_worker(id, &TOOLS[i], args);
        else call_summarize(id, args);
        return;
    }
    {
        char msg[160];
        snprintf(msg, sizeof(msg), "Unknown tool: %.100s", name);
        send_error(id, -32602, msg);
    }
}

static void handle_line(const char *line, size_t len)
{
    char perr[128];
    json_value *msg = json_parse(line, len, perr, sizeof(perr));
    const json_value *id, *params;
    const char *method, *ver;

    if (!msg) { send_error(NULL, -32700, "Parse error"); return; }
    if (msg->type != JSON_OBJECT) {
        send_error(NULL, -32600, msg->type == JSON_ARRAY ? "Batch requests are not supported" : "Invalid Request");
        json_free(msg);
        return;
    }
    id = json_get(msg, "id");
    method = json_get_str(msg, "method");
    ver = json_get_str(msg, "jsonrpc");
    params = json_get(msg, "params");
    if (id && id->type != JSON_STRING && id->type != JSON_NUMBER) {
        send_error(NULL, -32600, "Invalid Request: id must be a string or number");
    } else if (!method) {
        /* a response to a server request; we send none, so ignore */
        if (!(id && (json_get(msg, "result") || json_get(msg, "error"))))
            send_error(id, -32600, "Invalid Request: missing method");
    } else if (!ver || strcmp(ver, "2.0") != 0) {
        if (id) send_error(id, -32600, "Invalid Request: jsonrpc must be \"2.0\"");
    } else if (!id) {
        /* notification: notifications/initialized, notifications/cancelled, ... -> no reply */
    } else if (params && params->type != JSON_OBJECT && params->type != JSON_ARRAY) {
        send_error(id, -32602, "Invalid params");
    } else if (strcmp(method, "initialize") == 0) {
        do_initialize(id, params);
    } else if (strcmp(method, "ping") == 0) {
        jw w;
        begin_response(&w, id);
        jw_obj_begin(&w, "result");
        jw_obj_end(&w);
        jw_obj_end(&w);
        if (jw_result(&w)) send_line(jw_result(&w));
        jw_free(&w);
    } else if (strcmp(method, "tools/list") == 0) {
        do_tools_list(id);
    } else if (strcmp(method, "tools/call") == 0) {
        do_tools_call(id, params);
    } else {
        send_error(id, -32601, "Method not found");
    }
    json_free(msg);
}

static void usage(FILE *f)
{
    fputs(MCP_NAME " " TOOL_VERSION "\n"
          "stdio MCP server for usbpcap_worker (run by an MCP client, not interactively).\n"
          "\n"
          "  usbpcap_mcp [--pipe NAME] [--timeout-ms N]\n"
          "  usbpcap_mcp version\n"
          "\n"
          "The worker must already be running: usbpcap_worker serve (elevated).\n", f);
}

int wmain(int argc, wchar_t **wargv)
{
    HANDLE in;
    char *buf;
    size_t len = 0, cap = 65536;
    int discarding = 0, at_start = 1, i;

    snprintf(g.pipe, sizeof(g.pipe), "%s", DEFAULT_PIPE);
    snprintf(g.protocol, sizeof(g.protocol), "%s", FALLBACK_PROTOCOL);
    g.timeout_ms = 5000;
    for (i = 1; i < argc; ++i) {
        char a[64], v[256];
        util_wide_to_utf8(wargv[i], a, sizeof(a));
        if (strcmp(a, "version") == 0 || strcmp(a, "--version") == 0) { puts(TOOL_VERSION); return 0; }
        if (strcmp(a, "help") == 0 || strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) { usage(stdout); return 0; }
        if ((strcmp(a, "--pipe") == 0 || strcmp(a, "--timeout-ms") == 0) && i + 1 < argc) {
            util_wide_to_utf8(wargv[++i], v, sizeof(v));
            if (a[2] == 'p') {
                if (strncmp(v, "\\\\.\\pipe\\", 9) != 0 || strlen(v) >= sizeof(g.pipe)) {
                    fprintf(stderr, MCP_NAME ": --pipe must look like \\\\.\\pipe\\NAME\n");
                    return 1;
                }
                snprintf(g.pipe, sizeof(g.pipe), "%s", v);
            } else {
                long t = atol(v);
                if (t < 100 || t > 600000) { fprintf(stderr, MCP_NAME ": --timeout-ms must be 100..600000\n"); return 1; }
                g.timeout_ms = (DWORD)t;
            }
            continue;
        }
        fprintf(stderr, MCP_NAME ": unknown argument %s\n", a);
        usage(stderr);
        return 1;
    }

    in = GetStdHandle(STD_INPUT_HANDLE);
    g.out = GetStdHandle(STD_OUTPUT_HANDLE);
    buf = (char *)malloc(cap);
    if (!buf) return 1;
    fprintf(stderr, MCP_NAME " %s: forwarding to %s\n", TOOL_VERSION, g.pipe);

    for (;;) {
        DWORD got = 0;
        size_t start = 0, j;
        if (len == cap) {
            char *nb;
            if (cap >= MAX_LINE) { discarding = 1; len = 0; continue; }
            nb = (char *)realloc(buf, cap * 2);
            if (!nb) { discarding = 1; len = 0; continue; }
            buf = nb;
            cap *= 2;
        }
        if (!ReadFile(in, buf + len, (DWORD)(cap - len), &got, NULL) || got == 0) break; /* EOF / closed */
        j = len;
        len += got;
        if (at_start && len >= 3) {
            /* tolerate a UTF-8 BOM at stream start (.NET Framework writers emit one) */
            if ((unsigned char)buf[0] == 0xEF && (unsigned char)buf[1] == 0xBB && (unsigned char)buf[2] == 0xBF) {
                memmove(buf, buf + 3, len - 3);
                len -= 3;
            }
            at_start = 0;
            j = 0;
        }
        for (; j < len; ++j) {
            if (buf[j] != '\n') continue;
            if (discarding) {
                discarding = 0;
                send_error(NULL, -32700, "Parse error: message too large");
            } else {
                size_t end = j;
                if (end > start && buf[end - 1] == '\r') end--;
                if (end > start) handle_line(buf + start, end - start);
            }
            start = j + 1;
        }
        if (start > 0) {
            memmove(buf, buf + start, len - start);
            len -= start;
        }
    }
    free(buf);
    return 0;
}
