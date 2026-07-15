/*
 * whisper_transport_pico.h - Pico W HTTPS transport for whisper_keyless.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 viaGraph B.V. (Whisper Security)
 */
#ifndef WHISPER_TRANSPORT_PICO_H
#define WHISPER_TRANSPORT_PICO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * A whisper_https_fn for the Pico W. Pass an `struct altcp_tls_config *`
 * (created by the app with the trust anchor, e.g.
 * altcp_tls_create_config_client(ca_pem, ca_pem_len)) as the transport ctx:
 *
 *   whisper_transport_t t = { .ctx = tls_cfg, .https_request = whisper_pico_https };
 */
int whisper_pico_https(void *ctx,
                       const char *host, uint16_t port,
                       const char *method, const char *path,
                       const char *content_type,
                       const uint8_t *body, size_t body_len,
                       uint8_t *resp, size_t resp_cap, size_t *resp_len);

#ifdef __cplusplus
}
#endif
#endif /* WHISPER_TRANSPORT_PICO_H */
