/*
 * whisper_native.c - a POSIX + mbedTLS reference transport for whisper_keyless.
 *
 * Proves the portable core end to end against the LIVE public keyless endpoints:
 * verify an identity, resolve an AAAA over DoH, fetch RDAP. The same core code
 * runs unchanged on the Pico SDK (mbedTLS) and NXP MCUXpresso (wolfSSL); only the
 * https_request transport differs. This file IS that transport, for a host.
 *
 *   cc whisper_native.c ../../src/whisper_keyless.c -I../../src \
 *      -lmbedtls -lmbedx509 -lmbedcrypto -o whisper_native
 *   ./whisper_native <fqdn-or-/128> [doh-fqdn]
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 viaGraph B.V. (Whisper Security)
 */
#include "whisper_keyless.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/x509_crt.h>

#ifndef HOST_CA_BUNDLE
#define HOST_CA_BUNDLE "/etc/ssl/certs/ca-certificates.crt"
#endif

/* De-chunk an HTTP/1.1 Transfer-Encoding: chunked body in place. */
static size_t dechunk(uint8_t *b, size_t n) {
    size_t r = 0, w = 0;
    while (r < n) {
        size_t sz = 0; int any = 0;
        while (r < n && b[r] != '\r') {
            char c = (char)b[r++];
            int d = (c >= '0' && c <= '9') ? c - '0'
                  : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                  : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
            if (d < 0) break;
            sz = sz * 16 + (size_t)d; any = 1;
        }
        while (r < n && b[r] != '\n') r++;   /* to end of size line */
        if (r < n) r++;                      /* past '\n' */
        if (!any || sz == 0) break;
        if (r + sz > n) sz = n - r;
        memmove(b + w, b + r, sz);
        w += sz; r += sz;
        if (r + 2 <= n) r += 2;              /* trailing CRLF */
    }
    return w;
}

/* The whisper_https_fn: one HTTPS request/response over mbedTLS with CA checking. */
static int https_request(void *ctx,
                         const char *host, uint16_t port,
                         const char *method, const char *path,
                         const char *content_type,
                         const uint8_t *body, size_t body_len,
                         uint8_t *resp, size_t resp_cap, size_t *resp_len) {
    (void)ctx;
    char portstr[8];
    snprintf(portstr, sizeof portstr, "%u", port);

    mbedtls_net_context net;      mbedtls_net_init(&net);
    mbedtls_ssl_context ssl;      mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config conf;      mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt ca;          mbedtls_x509_crt_init(&ca);
    mbedtls_ctr_drbg_context drbg; mbedtls_ctr_drbg_init(&drbg);
    mbedtls_entropy_context ent;  mbedtls_entropy_init(&ent);

    int rc = WHISPER_ERR_TRANSPORT, status = WHISPER_ERR_TRANSPORT;
    const char *pers = "whisper";

    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent,
                              (const unsigned char *)pers, strlen(pers)) != 0) goto done;
    if (mbedtls_x509_crt_parse_file(&ca, HOST_CA_BUNDLE) < 0) goto done;
    if (mbedtls_net_connect(&net, host, portstr, MBEDTLS_NET_PROTO_TCP) != 0) goto done;
    if (mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
            MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) != 0) goto done;
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);   /* validate the chain */
    mbedtls_ssl_conf_ca_chain(&conf, &ca, NULL);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    if (mbedtls_ssl_setup(&ssl, &conf) != 0) goto done;
    if (mbedtls_ssl_set_hostname(&ssl, host) != 0) goto done;         /* SNI + name check */
    mbedtls_ssl_set_bio(&ssl, &net, mbedtls_net_send, mbedtls_net_recv, NULL);
    if (mbedtls_ssl_handshake(&ssl) != 0) goto done;
    if (mbedtls_ssl_get_verify_result(&ssl) != 0) goto done;          /* MUST be clean */

    /* build request */
    char req[1024];
    int rn = snprintf(req, sizeof req,
        "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: whisper-embedded-c\r\n"
        "Accept: application/dns-message, application/json\r\nConnection: close\r\n",
        method, path, host);
    if (content_type)
        rn += snprintf(req + rn, sizeof req - rn,
                       "Content-Type: %s\r\nContent-Length: %zu\r\n", content_type, body_len);
    rn += snprintf(req + rn, sizeof req - rn, "\r\n");
    for (int off = 0; off < rn; ) {
        int w = mbedtls_ssl_write(&ssl, (unsigned char *)req + off, rn - off);
        if (w <= 0) goto done;
        off += w;
    }
    for (size_t off = 0; off < body_len; ) {
        int w = mbedtls_ssl_write(&ssl, body + off, body_len - off);
        if (w <= 0) goto done;
        off += (size_t)w;
    }

    /* read whole response */
    static uint8_t raw[8192];
    size_t total = 0;
    for (;;) {
        int r = mbedtls_ssl_read(&ssl, raw + total, sizeof raw - total);
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (r <= 0) break;
        total += (size_t)r;
        if (total >= sizeof raw) break;
    }
    if (total < 12) goto done;

    /* parse status line + split headers/body */
    status = (int)strtol((char *)raw + 9, NULL, 10);
    uint8_t *hdr_end = (uint8_t *)memmem(raw, total, "\r\n\r\n", 4);
    if (!hdr_end) goto done;
    size_t hlen = (size_t)(hdr_end - raw) + 4;
    uint8_t *bodyp = raw + hlen;
    size_t blen = total - hlen;

    /* de-chunk if needed (case-insensitive header scan) */
    for (size_t i = 0; i + 8 < hlen; i++) {
        if ((raw[i] | 0x20) == 't' &&
            strncasecmp((char *)raw + i, "transfer-encoding", 17) == 0) {
            uint8_t *le = (uint8_t *)memchr(raw + i, '\n', hlen - i);
            size_t span = le ? (size_t)(le - (raw + i)) : (hlen - i);
            if (memmem(raw + i, span, "chunked", 7)) blen = dechunk(bodyp, blen);
            break;
        }
    }
    if (blen > resp_cap) blen = resp_cap;
    memcpy(resp, bodyp, blen);
    *resp_len = blen;
    rc = status;

done:
    mbedtls_ssl_close_notify(&ssl);
    mbedtls_net_free(&net);
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&ca);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);
    return (rc == WHISPER_ERR_TRANSPORT && status > 0) ? status : rc;
}

int main(int argc, char **argv) {
    const char *id  = argc > 1 ? argv[1] : "whisper.online";
    const char *doh = argc > 2 ? argv[2] : NULL;
    whisper_transport_t t = { .ctx = NULL, .https_request = https_request };

    printf("whisper-embedded-c keyless checks (host: mbedTLS transport)\n");
    printf("=========================================================\n");

    whisper_verify_t v;
    whisper_err_t e = whisper_verify(&t, id, &v);
    if (e == WHISPER_OK)
        printf("verify   %-45s is_agent=%d dane_ok=%d jws_ok=%d\n",
               id, v.is_whisper_agent, v.dane_ok, v.jws_ok);
    else
        printf("verify   %-45s ERROR %d\n", id, e);

    if (doh) {
        uint8_t a[16]; char s[64];
        e = whisper_resolve_aaaa(&t, doh, a);
        if (e == WHISPER_OK) {
            whisper_addr_to_str(a, s, sizeof s);
            printf("resolve  %-45s AAAA=%s\n", doh, s);
        } else {
            printf("resolve  %-45s ERROR %d\n", doh, e);
        }
    }

    /* RDAP, only when the id looks like an address */
    if (strchr(id, ':')) {
        static char rd[4096]; size_t rl = 0;
        e = whisper_rdap(&t, id, rd, sizeof rd, &rl);
        if (e == WHISPER_OK) {
            int agent = (memmem(rd, rl, "\"whisper", 8) || memmem(rd, rl, "agents.whisper", 14)) ? 1 : 0;
            printf("rdap     %-45s %zu bytes JSON (whisper-anchored=%d)\n", id, rl, agent);
        } else {
            printf("rdap     %-45s ERROR %d\n", id, e);
        }
    }
    return (e == WHISPER_OK) ? 0 : 1;
}
