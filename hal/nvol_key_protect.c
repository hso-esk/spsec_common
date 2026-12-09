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

#include "nvol_key_protect.h"
#include "crypto.h"
#include "crypto_kdf.h"
#include "randomgen.h"
#include "spsec_common.h"

#include <stdlib.h>
#include <string.h>

static const char *logger_name_ptr = "nvol_key_protect";
static const uint8_t k_magic[NVOL_SEAL_MAGIC_LEN] = {'S', 'P', 'K', '1'};
static const char k_kdf_salt[] = "spsec-nvol-key-protect-v1";

static uint8_t g_device_key[32];
static bool g_active = false;

signed char nvol_key_protect_init(const char *base_path_ptr) {
  nvol_key_protect_cleanup();
  if (platform_nvol_device_key(base_path_ptr, g_device_key) != 0) {
    LOG_CRITICAL(logger_name_ptr,
                 SPSEC_MSG("No device storage key: SPsec keys are stored UNPROTECTED "
                 "(SPsec201 §3.2 requires encrypted and authenticated storage)", "No device storage key: SPsec keys stored UNPROTECTED (SPsec201 3.2)"));
    return -1;
  }
  g_active = true;
  return 0;
}

void nvol_key_protect_cleanup(void) {
  spsec_explicit_bzero(g_device_key, sizeof(g_device_key));
  g_active = false;
}

bool nvol_key_protect_active(void) { return g_active; }

bool nvol_is_sealed(const uint8_t *blob_ptr, size_t blob_len) {
  return blob_ptr && blob_len >= NVOL_SEAL_OVERHEAD &&
         memcmp(blob_ptr, k_magic, NVOL_SEAL_MAGIC_LEN) == 0;
}

// Record key = HKDF(device key, salt, info = record path).
static signed char derive_record_key(const char *path_ptr, uint8_t key_ptr[32]) {
  return crypto_hkdf_sha256(g_device_key, sizeof(g_device_key),
                            (const uint8_t *)k_kdf_salt, sizeof(k_kdf_salt) - 1,
                            (const uint8_t *)path_ptr, strlen(path_ptr), key_ptr,
                            32) == 0
             ? 0
             : -1;
}

static signed char init_gcm(CryptoHandler *handler_ptr, uint8_t key_ptr[32],
                            uint8_t *nonce_ptr) {
  if (crypto_handler_init(handler_ptr) != SPSEC_SUCCESS)
    return -1;
  if (crypto_handler_select_algorithm(handler_ptr, CRYPTO_ALGO_AES_GCM) !=
          SPSEC_SUCCESS ||
      crypto_handler_set_context(handler_ptr, key_ptr, nonce_ptr,
                                 NVOL_SEAL_NONCE_LEN,
                                 NVOL_SEAL_TAG_LEN) != SPSEC_SUCCESS) {
    crypto_handler_destroy(handler_ptr);
    return -1;
  }
  return 0;
}

signed char nvol_seal(const char *path_ptr, const uint8_t *plain_ptr, size_t len,
                      uint8_t *out_ptr) {
  if (!g_active || !path_ptr || !plain_ptr || !out_ptr)
    return -1;

  RandomGenerator rg;
  if (random_generator_init(&rg) < 0)
    return -1;
  uint8_t *nonce_ptr = random_generator_get_bytes(&rg, NVOL_SEAL_NONCE_LEN);
  random_generator_free(&rg);
  if (!nonce_ptr)
    return -1;

  uint8_t record_key[32];
  CryptoHandler handler;
  signed char ret = -1;
  if (derive_record_key(path_ptr, record_key) == 0 &&
      init_gcm(&handler, record_key, nonce_ptr) == 0) {
    uint8_t *ct_ptr = out_ptr + NVOL_SEAL_MAGIC_LEN + NVOL_SEAL_NONCE_LEN;
    if (crypto_handler_encrypt_with_assoc_data(
            &handler, (uint8_t *)plain_ptr, len, ct_ptr, ct_ptr + len,
            (const uint8_t *)path_ptr, strlen(path_ptr)) == SPSEC_SUCCESS) {
      memcpy(out_ptr, k_magic, NVOL_SEAL_MAGIC_LEN);
      memcpy(out_ptr + NVOL_SEAL_MAGIC_LEN, nonce_ptr, NVOL_SEAL_NONCE_LEN);
      ret = 0;
    }
    crypto_handler_destroy(&handler);
  }
  spsec_explicit_bzero(record_key, sizeof(record_key));
  free(nonce_ptr);
  return ret;
}

signed char nvol_unseal(const char *path_ptr, const uint8_t *blob_ptr,
                        size_t blob_len, uint8_t *plain_ptr, size_t len) {
  if (!g_active || !path_ptr || !nvol_is_sealed(blob_ptr, blob_len) ||
      blob_len != len + NVOL_SEAL_OVERHEAD)
    return -1;

  uint8_t nonce[NVOL_SEAL_NONCE_LEN];
  memcpy(nonce, blob_ptr + NVOL_SEAL_MAGIC_LEN, sizeof(nonce));
  uint8_t record_key[32];
  CryptoHandler handler;
  signed char ret = -1;
  if (derive_record_key(path_ptr, record_key) == 0 &&
      init_gcm(&handler, record_key, nonce) == 0) {
    uint8_t *ct_ptr = (uint8_t *)blob_ptr + NVOL_SEAL_MAGIC_LEN + NVOL_SEAL_NONCE_LEN;
    if (crypto_handler_decrypt_with_assoc_data(
            &handler, ct_ptr, len, ct_ptr + len, plain_ptr,
            (const uint8_t *)path_ptr, strlen(path_ptr)) == SPSEC_SUCCESS) {
      ret = 0;
    } else {
      LOG_ERROR(logger_name_ptr,
                SPSEC_MSG("Sealed record '%s' failed authentication (tampered, moved or "
                "sealed under another device key)", "Sealed record '%s' failed authentication"),
                path_ptr);
      spsec_explicit_bzero(plain_ptr, len);
    }
    crypto_handler_destroy(&handler);
  }
  spsec_explicit_bzero(record_key, sizeof(record_key));
  return ret;
}
