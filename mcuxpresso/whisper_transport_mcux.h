/*
 * whisper_transport_mcux.h - NXP MCUXpresso HTTPS transport for whisper_keyless.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 viaGraph B.V. (Whisper Security)
 */
#ifndef WHISPER_TRANSPORT_MCUX_H
#define WHISPER_TRANSPORT_MCUX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * A whisper_https_fn for NXP MCUXpresso (lwIP + wolfSSL). Pass a WOLFSSL_CTX*
 * (created by the app with wolfSSL_CTX_new + wolfSSL_CTX_load_verify_buffer for
 * the trust anchor) as the transport ctx:
 *
 *   whisper_transport_t t = { .ctx = wolf_ctx, .https_request = whisper_mcux_https };
 */
int whisper_mcux_https(void *ctx,
                       const char *host, uint16_t port,
                       const char *method, const char *path,
                       const char *content_type,
                       const uint8_t *body, size_t body_len,
                       uint8_t *resp, size_t resp_cap, size_t *resp_len);

#ifdef __cplusplus
}
#endif
#endif /* WHISPER_TRANSPORT_MCUX_H */
