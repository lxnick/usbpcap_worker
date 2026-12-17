/* SPDX-License-Identifier: BSD-2-Clause */
#include "json.h"

#include <errno.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define JSON_MAX_DEPTH 32

typedef struct {
    const char *p;
    const char *end;
    char *err;
    size_t errcap;
    int failed;
} parser;

static void fail(parser *ps, const char *msg)
{
    if (!ps->failed) {
        ps->failed = 1;
        if (ps->err && ps->errcap) snprintf(ps->err, ps->errcap, "%s", msg);
    }
}

static void skip_ws(parser *ps)
{
    while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r')) ps->p++;
}

static json_value *new_value(json_type t)
{
    json_value *v = (json_value *)calloc(1, sizeof(json_value));
    if (v) v->type = t;
    return v;
}

void json_free(json_value *v)
{
    while (v) {
        json_value *next = v->next;
        json_free(v->child);
        free(v->key);
        free(v->str);
        free(v);
        v = next;
    }
}

static int hex4(parser *ps, unsigned *out)
{
    unsigned v = 0;
    int i;
    if (ps->end - ps->p < 4) return 0;
    for (i = 0; i < 4; ++i) {
        char c = ps->p[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
        else return 0;
    }
    ps->p += 4;
    *out = v;
    return 1;
}

static size_t put_utf8(char *dst, unsigned cp)
{
    if (cp < 0x80) { dst[0] = (char)cp; return 1; }
    if (cp < 0x800) { dst[0] = (char)(0xC0 | (cp >> 6)); dst[1] = (char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000) {
        dst[0] = (char)(0xE0 | (cp >> 12)); dst[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        dst[2] = (char)(0x80 | (cp & 0x3F)); return 3;
    }
    dst[0] = (char)(0xF0 | (cp >> 18)); dst[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    dst[2] = (char)(0x80 | ((cp >> 6) & 0x3F)); dst[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

/* ps->p points at the opening quote */
static char *parse_string_raw(parser *ps)
{
    const char *start;
    size_t cap;
    char *out;
    size_t n = 0;

    ps->p++; /* opening quote */
    start = ps->p;
    /* worst case: escaped content never grows beyond input length */
    cap = (size_t)(ps->end - start) + 1;
    out = (char *)malloc(cap);
    if (!out) { fail(ps, "out of memory"); return NULL; }

    while (ps->p < ps->end) {
        unsigned char c = (unsigned char)*ps->p;
        if (c == '"') {
            ps->p++;
            out[n] = '\0';
            return out;
        }
        if (c < 0x20) { fail(ps, "control character in string"); free(out); return NULL; }
        if (c == '\\') {
            ps->p++;
            if (ps->p >= ps->end) break;
            c = (unsigned char)*ps->p++;
            switch (c) {
            case '"': out[n++] = '"'; break;
            case '\\': out[n++] = '\\'; break;
            case '/': out[n++] = '/'; break;
            case 'b': out[n++] = '\b'; break;
            case 'f': out[n++] = '\f'; break;
            case 'n': out[n++] = '\n'; break;
            case 'r': out[n++] = '\r'; break;
            case 't': out[n++] = '\t'; break;
            case 'u': {
                unsigned cp;
                if (!hex4(ps, &cp)) { fail(ps, "bad \\u escape"); free(out); return NULL; }
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    unsigned lo;
                    if (ps->end - ps->p < 6 || ps->p[0] != '\\' || ps->p[1] != 'u') { fail(ps, "unpaired surrogate"); free(out); return NULL; }
                    ps->p += 2;
                    if (!hex4(ps, &lo) || lo < 0xDC00 || lo > 0xDFFF) { fail(ps, "bad low surrogate"); free(out); return NULL; }
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                    fail(ps, "unpaired surrogate"); free(out); return NULL;
                }
                if (cp == 0) { fail(ps, "NUL in string"); free(out); return NULL; }
                /* \uXXXX is 6 input bytes, at most 4 output bytes: fits */
                n += put_utf8(out + n, cp);
                break;
            }
            default:
                fail(ps, "bad escape"); free(out); return NULL;
            }
            continue;
        }
        out[n++] = (char)c;
        ps->p++;
    }
    fail(ps, "unterminated string");
    free(out);
    return NULL;
}

static json_value *parse_value(parser *ps, int depth);

static json_value *parse_number(parser *ps)
{
    const char *s = ps->p;
    char tmp[64];
    size_t len;
    char *endp;
    json_value *v;

    if (ps->p < ps->end && *ps->p == '-') ps->p++;
    if (ps->p >= ps->end) { fail(ps, "bad number"); return NULL; }
    if (*ps->p == '0') ps->p++;
    else if (*ps->p >= '1' && *ps->p <= '9') { while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') ps->p++; }
    else { fail(ps, "bad number"); return NULL; }
    if (ps->p < ps->end && *ps->p == '.') {
        ps->p++;
        if (ps->p >= ps->end || *ps->p < '0' || *ps->p > '9') { fail(ps, "bad number"); return NULL; }
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') ps->p++;
    }
    if (ps->p < ps->end && (*ps->p == 'e' || *ps->p == 'E')) {
        ps->p++;
        if (ps->p < ps->end && (*ps->p == '+' || *ps->p == '-')) ps->p++;
        if (ps->p >= ps->end || *ps->p < '0' || *ps->p > '9') { fail(ps, "bad number"); return NULL; }
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') ps->p++;
    }
    len = (size_t)(ps->p - s);
    if (len >= sizeof(tmp)) { fail(ps, "number too long"); return NULL; }
    memcpy(tmp, s, len);
    tmp[len] = '\0';
    v = new_value(JSON_NUMBER);
    if (!v) { fail(ps, "out of memory"); return NULL; }
    errno = 0;
    v->num = strtod(tmp, &endp);
    if (errno == ERANGE || !isfinite(v->num)) { json_free(v); fail(ps, "number out of range"); return NULL; }
    return v;
}

static int match_lit(parser *ps, const char *lit)
{
    size_t n = strlen(lit);
    if ((size_t)(ps->end - ps->p) < n || memcmp(ps->p, lit, n) != 0) return 0;
    ps->p += n;
    return 1;
}

static json_value *parse_array(parser *ps, int depth)
{
    json_value *arr = new_value(JSON_ARRAY);
    json_value **tail;
    if (!arr) { fail(ps, "out of memory"); return NULL; }
    tail = &arr->child;
    ps->p++; /* [ */
    skip_ws(ps);
    if (ps->p < ps->end && *ps->p == ']') { ps->p++; return arr; }
    for (;;) {
        json_value *item = parse_value(ps, depth + 1);
        if (!item) { json_free(arr); return NULL; }
        *tail = item;
        tail = &item->next;
        skip_ws(ps);
        if (ps->p < ps->end && *ps->p == ',') { ps->p++; continue; }
        if (ps->p < ps->end && *ps->p == ']') { ps->p++; return arr; }
        fail(ps, "expected , or ]");
        json_free(arr);
        return NULL;
    }
}

static json_value *parse_object(parser *ps, int depth)
{
    json_value *obj = new_value(JSON_OBJECT);
    json_value **tail;
    if (!obj) { fail(ps, "out of memory"); return NULL; }
    tail = &obj->child;
    ps->p++; /* { */
    skip_ws(ps);
    if (ps->p < ps->end && *ps->p == '}') { ps->p++; return obj; }
    for (;;) {
        char *key;
        json_value *item;
        skip_ws(ps);
        if (ps->p >= ps->end || *ps->p != '"') { fail(ps, "expected member name"); json_free(obj); return NULL; }
        key = parse_string_raw(ps);
        if (!key) { json_free(obj); return NULL; }
        skip_ws(ps);
        if (ps->p >= ps->end || *ps->p != ':') { free(key); fail(ps, "expected :"); json_free(obj); return NULL; }
        ps->p++;
        item = parse_value(ps, depth + 1);
        if (!item) { free(key); json_free(obj); return NULL; }
        item->key = key;
        *tail = item;
        tail = &item->next;
        skip_ws(ps);
        if (ps->p < ps->end && *ps->p == ',') { ps->p++; continue; }
        if (ps->p < ps->end && *ps->p == '}') { ps->p++; return obj; }
        fail(ps, "expected , or }");
        json_free(obj);
        return NULL;
    }
}

static json_value *parse_value(parser *ps, int depth)
{
    if (depth > JSON_MAX_DEPTH) { fail(ps, "nesting too deep"); return NULL; }
    skip_ws(ps);
    if (ps->p >= ps->end) { fail(ps, "unexpected end of input"); return NULL; }
    switch (*ps->p) {
    case '{': return parse_object(ps, depth);
    case '[': return parse_array(ps, depth);
    case '"': {
        json_value *v;
        char *s = parse_string_raw(ps);
        if (!s) return NULL;
        v = new_value(JSON_STRING);
        if (!v) { free(s); fail(ps, "out of memory"); return NULL; }
        v->str = s;
        return v;
    }
    case 't':
        if (match_lit(ps, "true")) { json_value *v = new_value(JSON_BOOL); if (v) v->boolean = 1; else fail(ps, "out of memory"); return v; }
        break;
    case 'f':
        if (match_lit(ps, "false")) { json_value *v = new_value(JSON_BOOL); if (!v) fail(ps, "out of memory"); return v; }
        break;
    case 'n':
        if (match_lit(ps, "null")) { json_value *v = new_value(JSON_NULL); if (!v) fail(ps, "out of memory"); return v; }
        break;
    default:
        if (*ps->p == '-' || (*ps->p >= '0' && *ps->p <= '9')) return parse_number(ps);
        break;
    }
    fail(ps, "unexpected character");
    return NULL;
}

json_value *json_parse(const char *text, size_t len, char *err, size_t errcap)
{
    parser ps;
    json_value *v;
    ps.p = text;
    ps.end = text + len;
    ps.err = err;
    ps.errcap = errcap;
    ps.failed = 0;
    if (err && errcap) err[0] = '\0';
    if (!text) { fail(&ps, "no input"); return NULL; }
    v = parse_value(&ps, 0);
    if (!v) return NULL;
    skip_ws(&ps);
    if (ps.p != ps.end) {
        fail(&ps, "trailing characters");
        json_free(v);
        return NULL;
    }
    return v;
}

const json_value *json_get(const json_value *obj, const char *key)
{
    const json_value *c;
    if (!obj || obj->type != JSON_OBJECT) return NULL;
    for (c = obj->child; c; c = c->next) {
        if (c->key && strcmp(c->key, key) == 0) return c;
    }
    return NULL;
}

const char *json_get_str(const json_value *obj, const char *key)
{
    const json_value *v = json_get(obj, key);
    return (v && v->type == JSON_STRING) ? v->str : NULL;
}

int json_get_int(const json_value *obj, const char *key, long long *out)
{
    const json_value *v = json_get(obj, key);
    if (!v || v->type == JSON_NULL) return 0;
    if (v->type != JSON_NUMBER) return -1;
    if (v->num != floor(v->num) || v->num < -9.0e15 || v->num > 9.0e15) return -1;
    *out = (long long)v->num;
    return 1;
}

int json_get_bool(const json_value *obj, const char *key, int *out)
{
    const json_value *v = json_get(obj, key);
    if (!v || v->type == JSON_NULL) return 0;
    if (v->type != JSON_BOOL) return -1;
    *out = v->boolean;
    return 1;
}

/* ---------------- writer ---------------- */

void jw_init(jw *w)
{
    memset(w, 0, sizeof(*w));
}

void jw_free(jw *w)
{
    free(w->buf);
    memset(w, 0, sizeof(*w));
}

static void jw_put(jw *w, const char *s, size_t n)
{
    if (w->oom) return;
    if (w->len + n + 1 > w->cap) {
        size_t nc = w->cap ? w->cap : 256;
        char *nb;
        while (nc < w->len + n + 1) nc *= 2;
        nb = (char *)realloc(w->buf, nc);
        if (!nb) { w->oom = 1; return; }
        w->buf = nb;
        w->cap = nc;
    }
    memcpy(w->buf + w->len, s, n);
    w->len += n;
    w->buf[w->len] = '\0';
}

static void jw_puts(jw *w, const char *s)
{
    jw_put(w, s, strlen(s));
}

void jw_append_escaped(jw *w, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    jw_put(w, "\"", 1);
    for (; *p; ++p) {
        char esc[8];
        switch (*p) {
        case '"': jw_put(w, "\\\"", 2); break;
        case '\\': jw_put(w, "\\\\", 2); break;
        case '\n': jw_put(w, "\\n", 2); break;
        case '\r': jw_put(w, "\\r", 2); break;
        case '\t': jw_put(w, "\\t", 2); break;
        case '\b': jw_put(w, "\\b", 2); break;
        case '\f': jw_put(w, "\\f", 2); break;
        default:
            if (*p < 0x20) {
                snprintf(esc, sizeof(esc), "\\u%04x", *p);
                jw_put(w, esc, 6);
            } else {
                jw_put(w, (const char *)p, 1);
            }
        }
    }
    jw_put(w, "\"", 1);
}

static void jw_sep(jw *w, const char *key)
{
    if (w->depth > 0) {
        if (!w->first[w->depth]) jw_put(w, ",", 1);
        w->first[w->depth] = 0;
    }
    if (key) {
        jw_append_escaped(w, key);
        jw_put(w, ":", 1);
    }
}

static void jw_open(jw *w, const char *key, const char *ch)
{
    jw_sep(w, key);
    jw_puts(w, ch);
    if (w->depth + 1 < (int)sizeof(w->first)) {
        w->depth++;
        w->first[w->depth] = 1;
    } else {
        w->oom = 1;
    }
}

static void jw_close(jw *w, const char *ch)
{
    jw_puts(w, ch);
    if (w->depth > 0) w->depth--;
}

void jw_obj_begin(jw *w, const char *key) { jw_open(w, key, "{"); }
void jw_obj_end(jw *w) { jw_close(w, "}"); }
void jw_arr_begin(jw *w, const char *key) { jw_open(w, key, "["); }
void jw_arr_end(jw *w) { jw_close(w, "]"); }

void jw_str(jw *w, const char *key, const char *value)
{
    jw_sep(w, key);
    if (value) jw_append_escaped(w, value);
    else jw_puts(w, "null");
}

void jw_int(jw *w, const char *key, long long value)
{
    char tmp[32];
    jw_sep(w, key);
    snprintf(tmp, sizeof(tmp), "%lld", value);
    jw_puts(w, tmp);
}

void jw_uint(jw *w, const char *key, unsigned long long value)
{
    char tmp[32];
    jw_sep(w, key);
    snprintf(tmp, sizeof(tmp), "%llu", value);
    jw_puts(w, tmp);
}

void jw_num(jw *w, const char *key, double value)
{
    char tmp[40];
    jw_sep(w, key);
    if (!isfinite(value)) { jw_puts(w, "null"); return; }
    snprintf(tmp, sizeof(tmp), "%.17g", value);
    jw_puts(w, tmp);
}

void jw_bool(jw *w, const char *key, int value)
{
    jw_sep(w, key);
    jw_puts(w, value ? "true" : "false");
}

void jw_null(jw *w, const char *key)
{
    jw_sep(w, key);
    jw_puts(w, "null");
}

void jw_raw(jw *w, const char *key, const char *raw_json)
{
    jw_sep(w, key);
    jw_puts(w, raw_json ? raw_json : "null");
}

void jw_value(jw *w, const char *key, const json_value *v)
{
    const json_value *c;
    if (!v) { jw_null(w, key); return; }
    switch (v->type) {
    case JSON_NULL: jw_null(w, key); break;
    case JSON_BOOL: jw_bool(w, key, v->boolean); break;
    case JSON_NUMBER:
        if (v->num == floor(v->num) && fabs(v->num) < 9007199254740992.0) jw_int(w, key, (long long)v->num);
        else jw_num(w, key, v->num);
        break;
    case JSON_STRING: jw_str(w, key, v->str); break;
    case JSON_ARRAY:
        jw_arr_begin(w, key);
        for (c = v->child; c; c = c->next) jw_value(w, NULL, c);
        jw_arr_end(w);
        break;
    case JSON_OBJECT:
        jw_obj_begin(w, key);
        for (c = v->child; c; c = c->next) jw_value(w, c->key, c);
        jw_obj_end(w);
        break;
    }
}

const char *jw_result(jw *w)
{
    if (w->oom) return NULL;
    if (!w->buf) jw_put(w, "", 0);
    return w->oom ? NULL : w->buf;
}
