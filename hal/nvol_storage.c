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

#include "nvol_storage.h"
#include <string.h>
#include "nvol_key_protect.h"
#include "spsec_common.h"
#include "nvol_storage_adapter.h"
#include "nvol_storage_registry.h"

static const NvolStorageVTable *g_active_vtable_ptr = NULL;

signed char nvol_storage_init(const char *base_path_ptr, bool use_bin_format) {
  const NvolStorageBackend *backend_ptr = nvol_storage_backend_default();
  if (!backend_ptr || !backend_ptr->vtable || !backend_ptr->vtable->init) {
    return -1;
  }
  g_active_vtable_ptr = backend_ptr->vtable;
  signed char ret = backend_ptr->vtable->init(base_path_ptr, use_bin_format);
  if (ret == 0) {
    nvol_key_protect_init(base_path_ptr);
  }
  return ret;
}

void nvol_storage_cleanup(void) {
  nvol_key_protect_cleanup();
  if (g_active_vtable_ptr && g_active_vtable_ptr->cleanup) {
    g_active_vtable_ptr->cleanup();
  }
  g_active_vtable_ptr = NULL;
}

signed char nvol_storage_read(const char *path_ptr, uint8_t *data_ptr, size_t max_len,
                              size_t *actual_len_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->read) {
    return -1;
  }
  return g_active_vtable_ptr->read(path_ptr, data_ptr, max_len, actual_len_ptr);
}

signed char nvol_storage_write(const char *path_ptr, const uint8_t *data_ptr,
                               size_t len) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->write) {
    return -1;
  }
  return g_active_vtable_ptr->write(path_ptr, data_ptr, len);
}

signed char nvol_storage_write_u8(const char *path_ptr, uint8_t value_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->write_u8) {
    return -1;
  }
  return g_active_vtable_ptr->write_u8(path_ptr, value_ptr);
}

signed char nvol_storage_read_u8(const char *path_ptr, uint8_t *value_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->read_u8) {
    return -1;
  }
  return g_active_vtable_ptr->read_u8(path_ptr, value_ptr);
}

signed char nvol_storage_write_u32(const char *path_ptr, uint32_t value_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->write_u32) {
    return -1;
  }
  return g_active_vtable_ptr->write_u32(path_ptr, value_ptr);
}

signed char nvol_storage_read_u32(const char *path_ptr, uint32_t *value_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->read_u32) {
    return -1;
  }
  return g_active_vtable_ptr->read_u32(path_ptr, value_ptr);
}

signed char nvol_storage_write_u64(const char *path_ptr, uint64_t value_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->write_u64) {
    return -1;
  }
  return g_active_vtable_ptr->write_u64(path_ptr, value_ptr);
}

signed char nvol_storage_read_u64(const char *path_ptr, uint64_t *value_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->read_u64) {
    return -1;
  }
  return g_active_vtable_ptr->read_u64(path_ptr, value_ptr);
}

signed char nvol_storage_write_u16(const char *path_ptr, uint16_t value_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->write_u16) {
    return -1;
  }
  return g_active_vtable_ptr->write_u16(path_ptr, value_ptr);
}

signed char nvol_storage_read_u16(const char *path_ptr, uint16_t *value_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->read_u16) {
    return -1;
  }
  return g_active_vtable_ptr->read_u16(path_ptr, value_ptr);
}

signed char nvol_storage_write_key_id(const char *path_ptr, uint32_t key_id_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->write_key_id) {
    return -1;
  }
  return g_active_vtable_ptr->write_key_id(path_ptr, key_id_ptr);
}

signed char nvol_storage_read_key_id(const char *path_ptr, uint32_t *key_id_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->read_key_id) {
    return -1;
  }
  return g_active_vtable_ptr->read_key_id(path_ptr, key_id_ptr);
}

signed char nvol_storage_write_varlen(const char *path_ptr,
                                      const uint8_t *data_ptr, size_t len) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->write_varlen) {
    return -1;
  }
  return g_active_vtable_ptr->write_varlen(path_ptr, data_ptr, len);
}

signed char nvol_storage_read_varlen(const char *path_ptr, uint8_t *data_ptr,
                                     size_t max_len, size_t *actual_len_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->read_varlen) {
    return -1;
  }
  return g_active_vtable_ptr->read_varlen(path_ptr, data_ptr, max_len, actual_len_ptr);
}

signed char nvol_storage_read_varlen_alloc(const char *path_ptr, uint8_t **data_ptr,
                                           size_t *len_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->read_varlen_alloc) {
    return -1;
  }
  return g_active_vtable_ptr->read_varlen_alloc(path_ptr, data_ptr, len_ptr);
}

// Store a secret record (key or pre-shared salt) sealed with the device
// storage key; unprotected only if the platform provides no device key.
static signed char write_secret(const char *path_ptr, const uint8_t *data_ptr,
                                size_t len) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->write) {
    return -1;
  }
  if (!nvol_key_protect_active()) {
    return g_active_vtable_ptr->write(path_ptr, data_ptr, len);
  }
  uint8_t blob[KEY_LEN + NVOL_SEAL_OVERHEAD];
  if (len > KEY_LEN || nvol_seal(path_ptr, data_ptr, len, blob) != 0) {
    return -1;
  }
  signed char ret =
      g_active_vtable_ptr->write(path_ptr, blob, len + NVOL_SEAL_OVERHEAD);
  spsec_explicit_bzero(blob, sizeof(blob));
  return ret;
}

// Load a secret record. A plaintext record from before at-rest protection
// is accepted once and immediately re-written sealed.
static signed char read_secret(const char *path_ptr, uint8_t *data_ptr,
                               size_t len) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->read) {
    return -1;
  }
  uint8_t blob[KEY_LEN + NVOL_SEAL_OVERHEAD];
  size_t blob_len = 0;
  if (len > KEY_LEN ||
      g_active_vtable_ptr->read(path_ptr, blob, sizeof(blob), &blob_len) != 0) {
    return -1;
  }
  signed char ret = -1;
  if (nvol_is_sealed(blob, blob_len)) {
    ret = nvol_unseal(path_ptr, blob, blob_len, data_ptr, len);
  } else if (blob_len == len) {
    memcpy(data_ptr, blob, len);
    ret = 0;
    if (nvol_key_protect_active()) {
      LOG_WARNING("nvol_storage", "Migrating plaintext record '%s' to sealed storage",
                  path_ptr);
      write_secret(path_ptr, data_ptr, len);
    }
  }
  if (ret != 0) {
    // E.g. an 8-byte salt written before the 16-byte salt of SPsec302 v1.44:
    // such key sets cannot be used and need a Manufacturer Reset (7Fh).
    LOG_WARNING("nvol_storage", "Record '%s' unreadable or of wrong length (%zu bytes stored)",
                path_ptr, blob_len);
  }
  spsec_explicit_bzero(blob, sizeof(blob));
  return ret;
}

signed char nvol_storage_write_key(const char *path_ptr, const uint8_t key_ptr[32]) {
  return write_secret(path_ptr, key_ptr, KEY_LEN);
}

signed char nvol_storage_read_key(const char *path_ptr, uint8_t key_ptr[32]) {
  return read_secret(path_ptr, key_ptr, KEY_LEN);
}

signed char nvol_storage_write_salt(const char *path_ptr,
                                    const uint8_t salt_ptr[SALT_LEN]) {
  return write_secret(path_ptr, salt_ptr, SALT_LEN);
}

signed char nvol_storage_read_salt(const char *path_ptr, uint8_t salt_ptr[SALT_LEN]) {
  return read_secret(path_ptr, salt_ptr, SALT_LEN);
}

signed char nvol_storage_delete(const char *path_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->delete) {
    return -1;
  }
  return g_active_vtable_ptr->delete(path_ptr);
}

bool nvol_storage_exists(const char *path_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->exists) {
    return false;
  }
  return g_active_vtable_ptr->exists(path_ptr);
}

void nvol_storage_list_keys(void) {
  if (g_active_vtable_ptr && g_active_vtable_ptr->list_keys) {
    g_active_vtable_ptr->list_keys();
  }
}

uint8_t *retrieve_dict_from_file(const char *filename_ptr, const char *key_ptr,
                                 size_t *out_len_ptr) {
  if (!g_active_vtable_ptr || !g_active_vtable_ptr->retrieve_dict_from_file) {
    return NULL;
  }
  return g_active_vtable_ptr->retrieve_dict_from_file(filename_ptr, key_ptr, out_len_ptr);
}