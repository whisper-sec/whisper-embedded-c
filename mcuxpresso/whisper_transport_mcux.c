/*
 * whisper_transport_mcux.c - an NXP MCUXpresso HTTPS transport for whisper_keyless.
 *
 * lwIP BSD sockets + wolfSSL. One blocking request/response per call, with server
 * certificate verification against a CA the application supplies (and SNI + name
 * check). The portable protocol logic lives in whisper_keyless.c and is identical
 * across platforms; this is only the MCUXpresso transport, built inside an
 * MCUXpresso project that includes the lwIP and wolfSSL middleware.
 *
 * The device's OWN identity key stays in the NXP SE050 (see whisper_se050.h); this
 * keyless transport never needs it - verify/resolve/RDAP are public checks.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 viaGraph B.V. (Whisper Security)
 */
#include "whisper_transport_mcux.h"
#include "whisper_keyless.h"

#include <stdio.h>
#include <string.h>

#include "lwip/sockets.h"
#include "lwip/netdb.h"

#include "wolfssl/ssl.h"

#ifndef WHISPER_MCUX_RXCAP
#define WHISPER_MCUX_RXCAP 8192
#endif

int whisper_mcux_https(void *ctx,
                       const char *host, uint16_t port,
                       const char *method, const char *path,
                       const char *content_type,
                       const uint8_t *body, size_t body_len,
                       uint8_t *resp, size_t resp_cap, size_t *resp_len) {
    WOLFSSL_CTX *wctx = (WOLFSSL_CTX *)ctx;   /* app-provided, CA already loaded */
    int fd = -1, rc = WHISPER_ERR_TRANSPORT, status = 0;
    WOLFSSL *ssl = NULL;

    /* resolve + TCP connect */
    char portstr[8];
    snprintf(portstr, sizeof portstr, "%u", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) return WHISPER_ERR_TRANSPORT;
    fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return WHISPER_ERR_TRANSPORT; }
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) goto done;

    /* TLS */
    ssl = wolfSSL_new(wctx);
    if (!ssl) goto done;
    wolfSSL_set_fd(ssl, fd);
    wolfSSL_check_domain_name(ssl, host);                 /* verify the cert name */
    wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, host, (unsigned short)strlen(host));
    if (wolfSSL_connect(ssl) != WOLFSSL_SUCCESS) goto done;

    /* request */
    char req[512];
    int rn = snprintf(req, sizeof req,
        "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: whisper-embedded-c\r\n"
        "Accept: application/dns-message, application/json\r\nConnection: close\r\n",
        method, path, host);
    if (content_type)
        rn += snprintf(req + rn, sizeof req - rn,
            "Content-Type: %s\r\nContent-Length: %u\r\n", content_type, (unsigned)body_len);
    rn += snprintf(req + rn, sizeof req - rn, "\r\n");
    if (wolfSSL_write(ssl, req, rn) != rn) goto done;
    if (body && body_len && wolfSSL_write(ssl, body, (int)body_len) != (int)body_len) goto done;

    /* response */
    static uint8_t raw[WHISPER_MCUX_RXCAP];
    size_t total = 0;
    for (;;) {
        int r = wolfSSL_read(ssl, raw + total, (int)(sizeof raw - total));
        if (r <= 0) break;
        total += (size_t)r;
        if (total >= sizeof raw) break;
    }
    if (total < 12 || memcmp(raw, "HTTP/1.", 7) != 0) goto done;
    status = (int)strtol((char *)raw + 9, NULL, 10);
    uint8_t *he = NULL;
    for (size_t i = 0; i + 4 <= total; i++)
        if (memcmp(raw + i, "\r\n\r\n", 4) == 0) { he = raw + i + 4; break; }
    if (!he) goto done;
    size_t blen = total - (size_t)(he - raw);
    if (blen > resp_cap) blen = resp_cap;
    memcpy(resp, he, blen);
    *resp_len = blen;
    rc = status ? status : WHISPER_ERR_TRANSPORT;

done:
    if (ssl) { wolfSSL_shutdown(ssl); wolfSSL_free(ssl); }
    if (fd >= 0) close(fd);
    if (res) freeaddrinfo(res);
    return rc;
}
