/*
 * Copyright (c) 2026
 *
 * Hochschule Offenburg, University of Applied Sciences
 * Institute for reliable Embedded Systems
 * and Communications Electronic (ivESK)
 *
 * This file is licensed as described in the "LICENSE" file
 * included within the root folder of this work.
 */

#ifndef NVOL_KEY_PROTECT_H
#define NVOL_KEY_PROTECT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// At-rest protection of key material (SPsec201 §3.2, SPsec103 §7.2): AES-256-GCM under a key derived
// from the device storage key, record path as AAD. Record: "SPK1" | nonce(12) | ciphertext | tag(16).
#define NVOL_SEAL_MAGIC_LEN 4
#define NVOL_SEAL_NONCE_LEN 12
#define NVOL_SEAL_TAG_LEN 16
#define NVOL_SEAL_OVERHEAD                                                     \
  (NVOL_SEAL_MAGIC_LEN + NVOL_SEAL_NONCE_LEN + NVOL_SEAL_TAG_LEN)

// Platform hook: fills key_ptr with the device-unique storage key (NVOL base dir given);
// returns 0, or -1 if the platform has none.
signed char platform_nvol_device_key(const char *base_path_ptr,
                                     uint8_t key_ptr[32]);

// Load the device storage key. Without one, records are stored unprotected
// and a critical warning is logged.
signed char nvol_key_protect_init(const char *base_path_ptr);
void nvol_key_protect_cleanup(void);
bool nvol_key_protect_active(void);

// Seal len bytes of plaintext for path_ptr into out_ptr (len +
// NVOL_SEAL_OVERHEAD bytes). Returns 0 on success.
signed char nvol_seal(const char *path_ptr, const uint8_t *plain_ptr, size_t len,
                      uint8_t *out_ptr);

// True if blob_ptr starts with the sealed-record marker.
bool nvol_is_sealed(const uint8_t *blob_ptr, size_t blob_len);

// Opens a sealed record for path_ptr; fails if modified, moved to another path or sealed under
// another device key. Returns 0 on success.
signed char nvol_unseal(const char *path_ptr, const uint8_t *blob_ptr,
                        size_t blob_len, uint8_t *plain_ptr, size_t len);

#endif // NVOL_KEY_PROTECT_H
