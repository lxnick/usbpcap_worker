/* SPDX-License-Identifier: BSD-2-Clause */
/* Minimal JSON reader (DOM) and writer, sufficient for the worker protocol
 * and the MCP JSON-RPC front end. UTF-8 in, UTF-8 out. */
#ifndef USBPCAP_WORKER_JSON_H
#define USBPCAP_WORKER_JSON_H

#include <stddef.h>

typedef enum {
    JSON_NULL,
    JSON_BOOL,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
} json_type;

typedef struct json_value {
    json_type type;
    char *key;               /* member name when inside an object */
    char *str;               /* JSON_STRING */
    double num;              /* JSON_NUMBER */
    int boolean;             /* JSON_BOOL */
    struct json_value *child; /* first element / member */
    struct json_value *next;  /* next sibling */
} json_value;

/* Parses exactly one JSON value (surrounding whitespace allowed).
 * Returns NULL on error and writes a message into err. */
json_value *json_parse(const char *text, size_t len, char *err, size_t errcap);
void json_free(json_value *v);

const json_value *json_get(const json_value *obj, const char *key);
/* NULL when missing or not a string */
const char *json_get_str(const json_value *obj, const char *key);
/* 1 = present and an integer in range, 0 = missing, -1 = present but invalid */
int json_get_int(const json_value *obj, const char *key, long long *out);
/* 1 = present bool, 0 = missing, -1 = present but not bool */
int json_get_bool(const json_value *obj, const char *key, int *out);

/* ---- writer ---- */
typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    int depth;
    unsigned char first[64];
    int oom;
} jw;

void jw_init(jw *w);
void jw_free(jw *w);
/* key == NULL inside arrays and for the root value */
void jw_obj_begin(jw *w, const char *key);
void jw_obj_end(jw *w);
void jw_arr_begin(jw *w, const char *key);
void jw_arr_end(jw *w);
void jw_str(jw *w, const char *key, const char *value); /* NULL value -> null */
void jw_int(jw *w, const char *key, long long value);
void jw_uint(jw *w, const char *key, unsigned long long value);
void jw_num(jw *w, const char *key, double value);
void jw_bool(jw *w, const char *key, int value);
void jw_null(jw *w, const char *key);
void jw_raw(jw *w, const char *key, const char *raw_json);
/* Re-emits a parsed value (integral numbers below 2^53 are written without
 * an exponent). Used to forward ids and worker responses unchanged. */
void jw_value(jw *w, const char *key, const json_value *v);
/* Returns the NUL-terminated buffer (owned by w) or NULL on OOM. */
const char *jw_result(jw *w);

/* Appends a JSON string literal (with quotes) of `s` to w. */
void jw_append_escaped(jw *w, const char *s);

#endif
