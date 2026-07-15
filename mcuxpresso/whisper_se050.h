/*
 * whisper_se050.h - anchor a device's Whisper identity in the NXP SE050.
 *
 * The keyless checks (verify / resolve / RDAP) need NO key. This interface is for
 * the other half: giving the device its OWN identity from a key that never leaves
 * the secure element. The SE050 holds the private key; only the PUBLIC key is ever
 * read out, and Whisper derives the device's /128 deterministically from it. The
 * private key is never exported, so a cloned board with a different SE050 derives a
 * different address and cannot present the DANE-pinned key.
 *
 * This is an INTERFACE. Implement it in your MCUXpresso project against the NXP
 * SE05x middleware (plug-and-trust / sss). A reference implementation of
 * whisper_se050_read_pubkey is a single sss_key_store_get_key on the key object at
 * `key_id`, returning its SubjectPublicKeyInfo (DER). See the README.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 viaGraph B.V. (Whisper Security)
 */
#ifndef WHISPER_SE050_H
#define WHISPER_SE050_H

#include <stddef.h>
#include <stdint.h>
#include "whisper_keyless.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Read the device's PUBLIC key (SubjectPublicKeyInfo, DER) from the SE050 object
 * at key_id into spki_der (up to cap); set *len. The private key stays in the chip.
 *
 * Reference (NXP plug-and-trust / sss):
 *   sss_object_t obj; sss_key_object_init(&obj, &ctx.ks);
 *   sss_key_object_get_handle(&obj, key_id);
 *   size_t bits = cap * 8;
 *   sss_key_store_get_key(&ctx.ks, &obj, spki_der, len, &bits);
 *
 * The resulting SPKI (base64) is what you pass to the control plane
 * (op:'connect', identity_public_key) to provision the device's routable /128 -
 * a keyed step done once, off the hot path.
 */
whisper_err_t whisper_se050_read_pubkey(uint32_t key_id,
                                        uint8_t *spki_der, size_t cap, size_t *len);

#ifdef __cplusplus
}
#endif
#endif /* WHISPER_SE050_H */
