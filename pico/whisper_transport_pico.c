/*
 * whisper_transport_pico.c - a Pico W HTTPS transport for whisper_keyless.
 *
 * lwIP altcp_tls (mbedTLS) over the CYW43 wifi, in the polling cyw43_arch model.
 * One blocking request/response per call, driven by cyw43_arch_poll, with server
 * certificate verification against a CA the application supplies (SNI set so the
 * name is checked too).
 *
 * The portable protocol logic lives in whisper_keyless.c and is identical across
 * platforms; this is only the Pico W transport. Build it inside a Pico project
 * that provides lwipopts.h + mbedtls_config.h on the include path (see
 * examples/pico_w for a working set).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 viaGraph B.V. (Whisper Security)
 */
#include "whisper_transport_pico.h"
#include "whisper_keyless.h"

#include <stdio.h>
#include <string.h>
#include "pico/stdlib.h"
#include "pico/cyw43_arch.h"
#include "lwip/dns.h"
#include "lwip/altcp_tls.h"

#ifndef WHISPER_PICO_TIMEOUT_MS
#define WHISPER_PICO_TIMEOUT_MS 15000
#endif
#ifndef WHISPER_PICO_RXCAP
#define WHISPER_PICO_RXCAP 8192
#endif

typedef struct {
    struct altcp_pcb *pcb;
    volatile int  done;        /* 0 running, 1 complete, <0 error */
    volatile int  dns_done;    /* 0 pending, 1 ok, <0 fail */
    ip_addr_t     ip;
    char          req[512];
    uint16_t      req_len;
    const uint8_t *body;
    size_t        body_len;
    uint8_t       rx[WHISPER_PICO_RXCAP];
    size_t        rx_len;
} pctx_t;

static void dns_cb(const char *name, const ip_addr_t *ip, void *arg) {
    (void)name;
    pctx_t *c = (pctx_t *)arg;
    if (ip) { c->ip = *ip; c->dns_done = 1; } else { c->dns_done = -1; }
}

static err_t recv_cb(void *arg, struct altcp_pcb *pcb, struct pbuf *p, err_t err) {
    pctx_t *c = (pctx_t *)arg;
    if (!p) { c->done = 1; return ERR_OK; }        /* peer closed: response complete */
    if (err == ERR_OK) {
        for (struct pbuf *q = p; q; q = q->next) {
            size_t room = sizeof c->rx - c->rx_len;
            size_t n = q->len < room ? q->len : room;
            memcpy(c->rx + c->rx_len, q->payload, n);
            c->rx_len += n;
        }
        altcp_recved(pcb, p->tot_len);
    }
    pbuf_free(p);
    return ERR_OK;
}

static void err_cb(void *arg, err_t err) {
    pctx_t *c = (pctx_t *)arg;
    (void)err;
    c->pcb = NULL;                                  /* lwIP already freed the pcb */
    if (c->done == 0) c->done = -1;
}

static err_t connected_cb(void *arg, struct altcp_pcb *pcb, err_t err) {
    pctx_t *c = (pctx_t *)arg;
    if (err != ERR_OK) { c->done = -1; return err; }
    altcp_write(pcb, c->req, c->req_len, TCP_WRITE_FLAG_COPY);
    if (c->body && c->body_len)
        altcp_write(pcb, c->body, (u16_t)c->body_len, TCP_WRITE_FLAG_COPY);
    altcp_output(pcb);
    return ERR_OK;
}

int whisper_pico_https(void *ctx,
                       const char *host, uint16_t port,
                       const char *method, const char *path,
                       const char *content_type,
                       const uint8_t *body, size_t body_len,
                       uint8_t *resp, size_t resp_cap, size_t *resp_len) {
    struct altcp_tls_config *tls = (struct altcp_tls_config *)ctx;  /* app-provided, carries the CA */
    static pctx_t c;
    memset(&c, 0, sizeof c);
    c.body = body;
    c.body_len = body_len;

    int rn = snprintf(c.req, sizeof c.req,
        "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: whisper-embedded-c\r\n"
        "Accept: application/dns-message, application/json\r\nConnection: close\r\n",
        method, path, host);
    if (content_type)
        rn += snprintf(c.req + rn, sizeof c.req - rn,
            "Content-Type: %s\r\nContent-Length: %u\r\n", content_type, (unsigned)body_len);
    rn += snprintf(c.req + rn, sizeof c.req - rn, "\r\n");
    if (rn <= 0 || rn >= (int)sizeof c.req) return WHISPER_ERR_BUFFER;
    c.req_len = (uint16_t)rn;

    /* resolve */
    cyw43_arch_lwip_begin();
    err_t d = dns_gethostbyname(host, &c.ip, dns_cb, &c);
    cyw43_arch_lwip_end();
    if (d == ERR_OK) c.dns_done = 1;
    absolute_time_t t0 = get_absolute_time();
    while (c.dns_done == 0 &&
           absolute_time_diff_us(t0, get_absolute_time()) < WHISPER_PICO_TIMEOUT_MS * 1000) {
        cyw43_arch_poll();
        sleep_ms(1);
    }
    if (c.dns_done != 1) return WHISPER_ERR_TRANSPORT;

    /* TLS connect (request is sent from connected_cb) */
    cyw43_arch_lwip_begin();
    c.pcb = altcp_tls_new(tls, IPADDR_TYPE_ANY);
    if (c.pcb) {
        altcp_arg(c.pcb, &c);
        altcp_recv(c.pcb, recv_cb);
        altcp_err(c.pcb, err_cb);
        mbedtls_ssl_set_hostname(altcp_tls_context(c.pcb), host);   /* SNI + name check */
        if (altcp_connect(c.pcb, &c.ip, port, connected_cb) != ERR_OK) c.done = -1;
    }
    cyw43_arch_lwip_end();
    if (!c.pcb) return WHISPER_ERR_TRANSPORT;

    /* pump until complete or timeout */
    t0 = get_absolute_time();
    while (c.done == 0 &&
           absolute_time_diff_us(t0, get_absolute_time()) < WHISPER_PICO_TIMEOUT_MS * 1000) {
        cyw43_arch_poll();
        sleep_ms(1);
    }
    cyw43_arch_lwip_begin();
    if (c.pcb) { altcp_close(c.pcb); c.pcb = NULL; }
    cyw43_arch_lwip_end();
    if (c.done < 0 || c.rx_len < 12) return WHISPER_ERR_TRANSPORT;

    /* split status line + headers/body */
    int status = 0;
    if (memcmp(c.rx, "HTTP/1.", 7) == 0)
        status = (int)strtol((char *)c.rx + 9, NULL, 10);
    uint8_t *he = NULL;
    for (size_t i = 0; i + 4 <= c.rx_len; i++)
        if (memcmp(c.rx + i, "\r\n\r\n", 4) == 0) { he = c.rx + i + 4; break; }
    if (!he) return WHISPER_ERR_TRANSPORT;
    size_t blen = c.rx_len - (size_t)(he - c.rx);
    if (blen > resp_cap) blen = resp_cap;
    memcpy(resp, he, blen);
    *resp_len = blen;
    return status ? status : WHISPER_ERR_TRANSPORT;
}
