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

#include "randomgen.h"
#include "spsec_common.h"

#include <stdlib.h>

#if !(defined(SDK_OS_BAREMETAL) || defined(LPC55_SERIES))
#include <pthread.h>
static pthread_mutex_t s_lock = PTHREAD_MUTEX_INITIALIZER;
#define RNG_LOCK() pthread_mutex_lock(&s_lock)
#define RNG_UNLOCK() pthread_mutex_unlock(&s_lock)
#else
#define RNG_LOCK() ((void)0)
#define RNG_UNLOCK() ((void)0)
#endif

static const char *logger_name_ptr = "random";

// One process-wide DRBG, seeded on first use: a DRBG per RandomGenerator drew fresh entropy per
// record, more than a slow source (LPC55S16 RNG, ~300 bytes/s) sustains.
static CryptoRng s_core;
static bool s_core_ready;

signed char random_generator_init(RandomGenerator *rg_ptr) {
  if (!rg_ptr)
    return -1;

  RNG_LOCK();
  if (!s_core_ready) {
    if (crypto_rng_init(&s_core) != 0) {
      RNG_UNLOCK();
      LOG_ERROR(logger_name_ptr, "Failed to initialise crypto RNG");
      rg_ptr->initialized = false;
      return -1;
    }
    s_core_ready = true;
    LOG_INFO(logger_name_ptr, "Random generator initialised");
  }
  RNG_UNLOCK();

  rg_ptr->initialized = true;
  return 0;
}

// Detaches rg_ptr; the shared DRBG stays seeded for the next user.
void random_generator_free(RandomGenerator *rg_ptr) {
  if (!rg_ptr)
    return;
  rg_ptr->initialized = false;
}

// Allocate num_bytes of random data; caller frees. NULL if uninit or the DRBG fails.
uint8_t *random_generator_get_bytes(RandomGenerator *rg_ptr, size_t num_bytes) {
  if (!rg_ptr || !rg_ptr->initialized) {
    LOG_ERROR(logger_name_ptr, "Random generator not initialized");
    return NULL;
  }

  uint8_t *bytes_ptr = malloc(num_bytes);
  if (!bytes_ptr) {
    LOG_ERROR(logger_name_ptr, "Failed to allocate memory for random bytes");
    return NULL;
  }

  RNG_LOCK();
  int ret = crypto_rng_get_bytes(&s_core, bytes_ptr, num_bytes);
  RNG_UNLOCK();
  if (ret != 0) {
    LOG_ERROR(logger_name_ptr, "Failed to generate random bytes");
    free(bytes_ptr);
    return NULL;
  }

  return bytes_ptr;
}
