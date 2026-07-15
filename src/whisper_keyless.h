/*
 * whisper_keyless.h - keyless Whisper agent-identity checks for microcontrollers.
 *
 * A tiny, portable, dependency-free C99 core: NO malloc, NO TLS of its own, NO
 * platform assumptions. The caller supplies an HTTPS transport bound to whatever
 * TLS stack the platform already has (mbedTLS on the Raspberry Pi Pico SDK,
 * wolfSSL on NXP MCUXpresso, mbedTLS or OpenSSL on a host), and this core does the
 * protocol work: build the request, parse the answer.
 *
 * Everything here is KEYLESS and public: verify a Whisper identity, resolve an
 * address over DoH, fetch RDAP. No API key, no account. The device's own secret
 * key (RP2350 OTP, NXP SE050, ...) never enters this library.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 viaGraph B.V. (Whisper Security)
 */
#ifndef WHISPER_KEYLESS_H
#define WHISPER_KEYLESS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- return codes -------------------------------------------------------- */
typedef enum {
    WHISPER_OK            =  0,
    WHISPER_ERR_TRANSPORT = -1,  /* the caller's https_request failed (TLS/socket) */
    WHISPER_ERR_HTTP      = -2,  /* a non-2xx HTTP status                          */
    WHISPER_ERR_PARSE     = -3,  /* the response did not parse                     */
    WHISPER_ERR_BUFFER    = -4,  /* a caller buffer was too small                  */
    WHISPER_ERR_ARG       = -5,  /* a bad argument                                 */
    WHISPER_ERR_NODATA    = -6   /* no answer of the requested kind                */
} whisper_err_t;

/* ---- HTTPS transport the caller provides --------------------------------- */
/*
 * Perform ONE HTTPS request to host:port and return the response BODY.
 *   method       "GET" or "POST"
 *   path         absolute request path, e.g. "/verify-identity/<id>"
 *   content_type NULL for GET; e.g. "application/dns-message" for a DoH POST
 *   body/body_len the request body (NULL/0 for GET)
 *   resp/resp_cap where to write the response body; *resp_len is set on success
 * Returns the HTTP status code (>0) on success, or a negative whisper_err_t on a
 * transport/TLS failure. The implementation MUST validate the server certificate.
 */
typedef int (*whisper_https_fn)(void *ctx,
                                const char *host, uint16_t port,
                                const char *method, const char *path,
                                const char *content_type,
                                const uint8_t *body, size_t body_len,
                                uint8_t *resp, size_t resp_cap, size_t *resp_len);

typedef struct whisper_transport {
    void            *ctx;   /* opaque, passed back to https_request */
    whisper_https_fn https_request;
} whisper_transport_t;

/* ---- endpoints (override at compile time if you self-host) ---------------- */
#ifndef WHISPER_VERIFY_HOST
#define WHISPER_VERIFY_HOST "whisper.online"      /* GET /verify-identity/<id>  */
#endif
#ifndef WHISPER_RDAP_HOST
#define WHISPER_RDAP_HOST   "rdap.whisper.online" /* GET /ip/<addr>             */
#endif
#ifndef WHISPER_DOH_HOST
#define WHISPER_DOH_HOST    "cloudflare-dns.com"  /* keyless RFC 8484 resolver  */
#endif
#ifndef WHISPER_DOH_PATH
#define WHISPER_DOH_PATH    "/dns-query"
#endif
#ifndef WHISPER_HTTPS_PORT
#define WHISPER_HTTPS_PORT  443
#endif

/* ---- keyless result ------------------------------------------------------- */
typedef struct {
    int is_whisper_agent; /* 1 = a real, DANE-anchored Whisper agent identity */
    int dane_ok;          /* served leaf SPKI == the DNSSEC-signed TLSA pin   */
    int jws_ok;           /* the RDAP JWS signature verified                  */
} whisper_verify_t;

/* ---- public API (all keyless) -------------------------------------------- */

/* Verify a Whisper identity by address or fqdn.
 * GET https://whisper.online/verify-identity/<id> then parse the verdict. */
whisper_err_t whisper_verify(const whisper_transport_t *t,
                             const char *id, whisper_verify_t *out);

/* Resolve an AAAA over DoH (RFC 8484) and write the 16-byte address. */
whisper_err_t whisper_resolve_aaaa(const whisper_transport_t *t,
                                   const char *fqdn, uint8_t addr16[16]);

/* Fetch the raw RDAP JSON for a /128 into buf for the caller to inspect. */
whisper_err_t whisper_rdap(const whisper_transport_t *t,
                           const char *addr, char *buf, size_t cap, size_t *len);

/* ---- small helpers, exposed for reuse + testing --------------------------- */

/* Build an RFC 8484 DoH query message for (qname, qtype). Returns the byte
 * length written to out, or a negative whisper_err_t. */
int whisper_dns_build_query(uint8_t *out, size_t cap,
                            const char *qname, uint16_t qtype);

/* Parse the first AAAA (type 28) answer from a DNS response message. */
whisper_err_t whisper_dns_parse_aaaa(const uint8_t *msg, size_t len,
                                     uint8_t addr16[16]);

/* Format a 16-byte address as a full (non-compressed) IPv6 string. Returns the
 * string length, or a negative whisper_err_t. */
int whisper_addr_to_str(const uint8_t addr16[16], char *out, size_t cap);

#define WHISPER_QTYPE_AAAA 28

#ifdef __cplusplus
}
#endif
#endif /* WHISPER_KEYLESS_H */
