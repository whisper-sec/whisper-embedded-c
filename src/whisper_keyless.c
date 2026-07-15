/*
 * whisper_keyless.c - see whisper_keyless.h.
 *
 * Portable C99, no malloc, no TLS. Every buffer is bounds-checked: be liberal in
 * what we accept off the wire, conservative in what we emit.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 viaGraph B.V. (Whisper Security)
 */
#include "whisper_keyless.h"
#include <string.h>

/* ---- tiny string helpers (no libc beyond string.h) ----------------------- */

/* Append src to dst[*pos..cap); returns 0 on success, -1 if it would overflow. */
static int sappend(char *dst, size_t cap, size_t *pos, const char *src) {
    size_t n = strlen(src);
    if (*pos + n + 1 > cap) return -1;
    memcpy(dst + *pos, src, n);
    *pos += n;
    dst[*pos] = '\0';
    return 0;
}

/* Find "key" as a JSON name and read the boolean that follows the ':'.
 * Returns 1 (true), 0 (false), or -1 (not found / not a boolean). */
static int json_bool(const uint8_t *b, size_t n, const char *key) {
    size_t klen = strlen(key);
    if (n < klen + 2) return -1;
    for (size_t i = 0; i + klen + 1 < n; i++) {
        if (b[i] != '"') continue;
        if (memcmp(b + i + 1, key, klen) != 0) continue;
        if (b[i + 1 + klen] != '"') continue;
        size_t j = i + 1 + klen + 1;
        while (j < n && (b[j] == ' ' || b[j] == ':' || b[j] == '\t')) j++;
        if (j + 4 <= n && memcmp(b + j, "true", 4) == 0)  return 1;
        if (j + 5 <= n && memcmp(b + j, "false", 5) == 0) return 0;
        return -1;
    }
    return -1;
}

/* ---- DNS wire (RFC 1035 / RFC 8484) -------------------------------------- */

int whisper_dns_build_query(uint8_t *out, size_t cap,
                            const char *qname, uint16_t qtype) {
    if (!out || !qname) return WHISPER_ERR_ARG;
    if (cap < 12 + 5) return WHISPER_ERR_BUFFER;
    size_t p = 0;
    /* header: id=0 (DoH ignores it), flags RD=1, qd=1, rest 0 */
    out[p++] = 0x00; out[p++] = 0x00;
    out[p++] = 0x01; out[p++] = 0x00;
    out[p++] = 0x00; out[p++] = 0x01;
    out[p++] = 0x00; out[p++] = 0x00;
    out[p++] = 0x00; out[p++] = 0x00;
    out[p++] = 0x00; out[p++] = 0x00;
    /* qname: length-prefixed labels */
    const char *s = qname;
    while (*s) {
        const char *dot = s;
        while (*dot && *dot != '.') dot++;
        size_t label = (size_t)(dot - s);
        if (label == 0 || label > 63) return WHISPER_ERR_ARG;
        if (p + 1 + label + 1 + 4 > cap) return WHISPER_ERR_BUFFER;
        out[p++] = (uint8_t)label;
        memcpy(out + p, s, label);
        p += label;
        s = (*dot == '.') ? dot + 1 : dot;
    }
    out[p++] = 0x00;                          /* root label */
    out[p++] = (uint8_t)(qtype >> 8);
    out[p++] = (uint8_t)(qtype & 0xff);
    out[p++] = 0x00; out[p++] = 0x01;         /* class IN */
    return (int)p;
}

/* Advance past a (possibly compressed) name starting at *off. */
static whisper_err_t skip_name(const uint8_t *msg, size_t len, size_t *off) {
    size_t o = *off;
    int hops = 0;
    for (;;) {
        if (o >= len) return WHISPER_ERR_PARSE;
        uint8_t c = msg[o];
        if ((c & 0xC0) == 0xC0) {             /* compression pointer: 2 bytes */
            if (o + 2 > len) return WHISPER_ERR_PARSE;
            *off = o + 2;
            return WHISPER_OK;
        }
        if (c == 0) { *off = o + 1; return WHISPER_OK; }  /* root */
        if (c > 63) return WHISPER_ERR_PARSE;
        o += 1 + c;
        if (++hops > 128) return WHISPER_ERR_PARSE;       /* label-count guard */
    }
}

whisper_err_t whisper_dns_parse_aaaa(const uint8_t *msg, size_t len,
                                     uint8_t addr16[16]) {
    if (!msg || len < 12 || !addr16) return WHISPER_ERR_ARG;
    if (msg[3] & 0x0F) return WHISPER_ERR_NODATA;         /* rcode != 0 */
    uint16_t qd = (uint16_t)((msg[4] << 8) | msg[5]);
    uint16_t an = (uint16_t)((msg[6] << 8) | msg[7]);
    size_t off = 12;
    for (uint16_t i = 0; i < qd; i++) {                   /* skip questions */
        if (skip_name(msg, len, &off) != WHISPER_OK) return WHISPER_ERR_PARSE;
        if (off + 4 > len) return WHISPER_ERR_PARSE;
        off += 4;                                         /* qtype + qclass */
    }
    for (uint16_t i = 0; i < an; i++) {                   /* walk answers */
        if (skip_name(msg, len, &off) != WHISPER_OK) return WHISPER_ERR_PARSE;
        if (off + 10 > len) return WHISPER_ERR_PARSE;
        uint16_t type = (uint16_t)((msg[off] << 8) | msg[off + 1]);
        uint16_t rdlen = (uint16_t)((msg[off + 8] << 8) | msg[off + 9]);
        off += 10;
        if (off + rdlen > len) return WHISPER_ERR_PARSE;
        if (type == WHISPER_QTYPE_AAAA && rdlen == 16) {
            memcpy(addr16, msg + off, 16);
            return WHISPER_OK;
        }
        off += rdlen;
    }
    return WHISPER_ERR_NODATA;
}

int whisper_addr_to_str(const uint8_t a[16], char *out, size_t cap) {
    static const char hx[] = "0123456789abcdef";
    if (!a || !out || cap < 40) return WHISPER_ERR_BUFFER;
    size_t p = 0;
    for (int g = 0; g < 8; g++) {
        if (g) out[p++] = ':';
        out[p++] = hx[a[2 * g] >> 4];
        out[p++] = hx[a[2 * g] & 0xf];
        out[p++] = hx[a[2 * g + 1] >> 4];
        out[p++] = hx[a[2 * g + 1] & 0xf];
    }
    out[p] = '\0';
    return (int)p;
}

/* ---- public API ---------------------------------------------------------- */

static int status_ok(int http) { return http >= 200 && http < 300; }

whisper_err_t whisper_verify(const whisper_transport_t *t,
                             const char *id, whisper_verify_t *out) {
    if (!t || !t->https_request || !id || !out) return WHISPER_ERR_ARG;
    char path[256];
    size_t p = 0;
    if (sappend(path, sizeof path, &p, "/verify-identity/") ||
        sappend(path, sizeof path, &p, id))
        return WHISPER_ERR_BUFFER;

    uint8_t resp[512];
    size_t rlen = 0;
    int http = t->https_request(t->ctx, WHISPER_VERIFY_HOST, WHISPER_HTTPS_PORT,
                                "GET", path, NULL, NULL, 0,
                                resp, sizeof resp, &rlen);
    if (http < 0) return WHISPER_ERR_TRANSPORT;
    if (!status_ok(http)) return WHISPER_ERR_HTTP;

    int agent = json_bool(resp, rlen, "is_whisper_agent");
    if (agent < 0) return WHISPER_ERR_PARSE;
    out->is_whisper_agent = agent;
    int d = json_bool(resp, rlen, "dane_ok");
    int j = json_bool(resp, rlen, "jws_ok");
    out->dane_ok = (d == 1);
    out->jws_ok  = (j == 1);
    return WHISPER_OK;
}

whisper_err_t whisper_resolve_aaaa(const whisper_transport_t *t,
                                   const char *fqdn, uint8_t addr16[16]) {
    if (!t || !t->https_request || !fqdn || !addr16) return WHISPER_ERR_ARG;
    uint8_t q[300];
    int qn = whisper_dns_build_query(q, sizeof q, fqdn, WHISPER_QTYPE_AAAA);
    if (qn < 0) return (whisper_err_t)qn;

    uint8_t resp[1024];
    size_t rlen = 0;
    int http = t->https_request(t->ctx, WHISPER_DOH_HOST, WHISPER_HTTPS_PORT,
                                "POST", WHISPER_DOH_PATH, "application/dns-message",
                                q, (size_t)qn, resp, sizeof resp, &rlen);
    if (http < 0) return WHISPER_ERR_TRANSPORT;
    if (!status_ok(http)) return WHISPER_ERR_HTTP;
    return whisper_dns_parse_aaaa(resp, rlen, addr16);
}

whisper_err_t whisper_rdap(const whisper_transport_t *t,
                           const char *addr, char *buf, size_t cap, size_t *len) {
    if (!t || !t->https_request || !addr || !buf) return WHISPER_ERR_ARG;
    char path[128];
    size_t p = 0;
    if (sappend(path, sizeof path, &p, "/ip/") ||
        sappend(path, sizeof path, &p, addr))
        return WHISPER_ERR_BUFFER;

    size_t rlen = 0;
    int http = t->https_request(t->ctx, WHISPER_RDAP_HOST, WHISPER_HTTPS_PORT,
                                "GET", path, NULL, NULL, 0,
                                (uint8_t *)buf, cap, &rlen);
    if (http < 0) return WHISPER_ERR_TRANSPORT;
    if (!status_ok(http)) return WHISPER_ERR_HTTP;
    if (len) *len = rlen;
    return WHISPER_OK;
}
