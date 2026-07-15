/*
 * Pico W example: keyless Whisper identity checks over wifi + TLS.
 *
 * Connects to wifi, then uses the portable whisper_keyless core with the Pico W
 * transport to verify a Whisper identity and fetch its RDAP, KEYLESS (no account).
 * The trust anchors are Let's Encrypt / ISRG X1 + X2 (ca_roots.h).
 *
 * Build (from this dir), passing your wifi + the SDK path:
 *   PICO_SDK_PATH=/path/to/pico-sdk cmake -B build -DPICO_BOARD=pico_w \
 *       -DWIFI_SSID=myssid -DWIFI_PASSWORD=mypass
 *   cmake --build build           # -> build/whisper_pico_w.uf2
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 viaGraph B.V. (Whisper Security)
 */
#include <stdio.h>
#include "pico/stdlib.h"
#include "pico/cyw43_arch.h"
#include "lwip/altcp_tls.h"

#include "whisper_keyless.h"
#include "whisper_transport_pico.h"
#include "ca_roots.h"

#ifndef WHISPER_DEMO_ID
#define WHISPER_DEMO_ID "whisper.online"     /* an fqdn or a /128 to check */
#endif

int main(void) {
    stdio_init_all();
    if (cyw43_arch_init()) { printf("wifi init failed\n"); return 1; }
    cyw43_arch_enable_sta_mode();
    printf("connecting to wifi \"%s\"...\n", WIFI_SSID);
    if (cyw43_arch_wifi_connect_timeout_ms(WIFI_SSID, WIFI_PASSWORD,
                                           CYW43_AUTH_WPA2_AES_PSK, 30000)) {
        printf("wifi connect failed\n");
        return 1;
    }
    printf("wifi up\n");

    struct altcp_tls_config *cfg =
        altcp_tls_create_config_client((const uint8_t *)whisper_ca_roots,
                                       sizeof(whisper_ca_roots));
    if (!cfg) { printf("tls config failed\n"); return 1; }

    whisper_transport_t t = { .ctx = cfg, .https_request = whisper_pico_https };

    whisper_verify_t v;
    whisper_err_t e = whisper_verify(&t, WHISPER_DEMO_ID, &v);
    if (e == WHISPER_OK)
        printf("verify %s: is_agent=%d dane_ok=%d jws_ok=%d\n",
               WHISPER_DEMO_ID, v.is_whisper_agent, v.dane_ok, v.jws_ok);
    else
        printf("verify %s: error %d\n", WHISPER_DEMO_ID, e);

    altcp_tls_free_config(cfg);
    cyw43_arch_deinit();
    while (true) tight_loop_contents();
}
