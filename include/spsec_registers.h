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

#ifndef SPSEC_REGISTERS_H
#define SPSEC_REGISTERS_H

#include <stdint.h>

#define SPSEC_CAPABILITY_AES_GCM (1U << 0)
#define SPSEC_CAPABILITY_CHACHA20_POLY1305 (1U << 1)
#define SPSEC_CAPABILITY_ASCON128 (1U << 2)
#define SPSEC_CAPABILITY_BACKEND_MBEDTLS (1U << 4)
#define SPSEC_CAPABILITY_BACKEND_WOLFSSL (1U << 5)

// Register definitions per SPsec201 v1.38 and SPsec302 CAN FD Mapping v1.44.

/* Register Address Definitions */
typedef enum {
  /* 00h-1Fh: Reserved */

  /* 20h-2Fh: Keys (Write-Only) */
  SPSEC_REG_PROVISIONING_KEY = 0x21, /* 256 bits */
  SPSEC_REG_INTEGRATOR_KEY = 0x22,   /* 256 bits */
  SPSEC_REG_SEED_KEY = 0x23,         /* 256 bits */

  /* 30h-3Fh: Key Salt (Write-Only) */
  SPSEC_REG_PROVISIONING_KEY_SALT = 0x31, /* 128 bits */
  SPSEC_REG_INTEGRATOR_KEY_SALT = 0x32,   /* 128 bits */
  SPSEC_REG_SEED_KEY_SALT = 0x33,         /* 128 bits */

  /* 40h-4Fh: Key ID (Read-Write) */
  SPSEC_REG_PROVISIONING_KEY_ID = 0x41, /* 32 bits */
  SPSEC_REG_INTEGRATOR_KEY_ID = 0x42,   /* 32 bits */
  SPSEC_REG_SEED_KEY_ID = 0x43,         /* 32 bits */

  /* 50h-5Fh: SPsec Information (Read-Only) */
  SPSEC_REG_STATUS = 0x50,               /* 8 bits */
  SPSEC_REG_LAST_SECURITY_EVENT = 0x51,  /* 16 bits */
  SPSEC_REG_CORE_VERSION_INFO = 0x57,    /* String: SPsec firmware version */
  SPSEC_REG_GENERIC_VERSION_INFO = 0x58, /* String: "201-x.yy" */
  SPSEC_REG_MAPPING_VERSION_INFO = 0x59, /* String */

  /* 60h-7Fh: SPsec Configuration */
  SPSEC_REG_PARTICIPANT_ID = 0x60,           /* 8 bits, WO, next power cycle, 0 disables */
  SPSEC_REG_SECURE_HEARTBEAT_TIMING = 0x61,  /* 8 bits */
  SPSEC_REG_SYNC_ROLE_ACTIVATION = 0x63,     /* 8 bits */
  SPSEC_REG_TIMESTAMP_VALIDITY_BITS = 0x64,  /* 8 bits, CONST here (fixed at start) */
  SPSEC_REG_CAN_FD_BIT_RATE = 0x7B,          /* 16 bits, RW, next power cycle, default 0102h */
  SPSEC_REG_DEVICE_RESET = 0x7D,             /* 32 bits, write-only */
  SPSEC_REG_RESET_UNCOMMISSIONED = 0x7E,     /* 32 bits, write-only, Provisioning session */
  SPSEC_REG_MANUFACTURER_RESET = 0x7F,       /* 32 bits, write-only, Integrator session */

  /* 80h-8Fh: SPsec Device Information (Read-Only) */
  SPSEC_REG_DEVICE_IDENTIFICATION = 0x81, /* String */
  SPSEC_REG_MCU_SERIAL_NUMBER = 0x82,     /* 128 bits */

  /* D0h-EFh: Manufacturer Specific. Code update is an extension of this
   * implementation, not part of SPsec201/302 v1.38/v1.44. */
  SPSEC_REG_MANUFACTURER_SPECIFIC_START = 0xD0,
  SPSEC_REG_CODE_UPDATE_CAPABILITIES = 0xD0, /* 32 bits, read-only */
  SPSEC_REG_PUBLIC_AUTH_KEY = 0xD1,          /* Read-only */
  SPSEC_REG_CODE_UPDATE_FILE = 0xD2,         /* Write-only */
  SPSEC_REG_FLM_STATUS = 0xD3,               /* Read-only, FLM status record */
  SPSEC_REG_FLM_RECEIPT_CHALLENGE = 0xD4,    /* Write-only, install receipt challenge (FLM ADR 0037) */
  SPSEC_REG_FLM_RECEIPT = 0xD5,              /* Read-only, install receipt (FLM ADR 0037) */
  SPSEC_REG_MANUFACTURER_SPECIFIC_END = 0xEF
} spsec_register_t;

/* Maximum length of the Code Update File (D2h), 4096 bytes. */
#ifndef SPSEC_REG_CODE_UPDATE_FILE_MAX_LEN
#define SPSEC_REG_CODE_UPDATE_FILE_MAX_LEN 4096U
#endif

/* FLM status record in D3h (FLM_STATUS_LEN, flm_update.h), little-endian:
 * [0] format (1; 0 = FLM not available) [1] state [2] maintenance
 * [4..7] installed version [8..11] staged version (0 = none)
 * [12..13] last result (int16) [14..15] stagings this power cycle
 * [16..19] update-bank erase count. */
#define SPSEC_REG_FLM_STATUS_LEN 20U

/* FLM install receipt (FLM ADR 0037, 0043), component 0, Integrator Key session only.
 * D4h (write-only, 16 bytes): the FLM SUIT service's fresh challenge, kept in RAM
 * (a reset drops it; a new one replaces it).
 * D5h (read-only, 52 bytes): the D3h status record as it is now, then
 * HMAC-SHA256(K_rcpt, "FLM receipt v1" || 00h || status record || challenge),
 * K_rcpt = HKDF-SHA256(PSK_UP, salt 0^32, info "FLM receipt key v1"). Reading
 * uses the challenge up: no challenge, no receipt. Only participants with
 * PSK_UP (HMAC profile) have these registers (D0h bit 2). */
#define SPSEC_REG_FLM_RECEIPT_CHALLENGE_LEN 16U
#define SPSEC_REG_FLM_RECEIPT_LEN 52U

/* SPsec Participant States as defined in the specification */
typedef enum {
  SPSEC_STATE_NOT_SET = 0,
  SPSEC_STATE_WAITING = 1,
  SPSEC_STATE_SECURE = 2,
  SPSEC_STATE_WARNING = 3,
  SPSEC_STATE_CONFIGURATION = 4,
  SPSEC_STATE_SHUTDOWN = 5
} spsec_state_t;

/* State transition events */
typedef enum {
  SPSEC_EVENT_STARTUP = 0,
  SPSEC_EVENT_SECURITY_ESTABLISHED,
  SPSEC_EVENT_SECURITY_EVENT,
  SPSEC_EVENT_EVENTS_CLEAR,
  SPSEC_EVENT_SECURITY_ABORT,
  SPSEC_EVENT_ENTER_CONFIG,
  SPSEC_EVENT_EXIT_CONFIG,
  SPSEC_EVENT_SHUTDOWN
} spsec_event_t;

/* Secure Heartbeat Timing Values (61h) */
typedef enum {
  SPSEC_HEARTBEAT_DISABLED = 0,
  SPSEC_HEARTBEAT_8S = 1,
  SPSEC_HEARTBEAT_4S = 2,
  SPSEC_HEARTBEAT_2S = 3,
  SPSEC_HEARTBEAT_1S = 4,
  SPSEC_HEARTBEAT_500MS = 5,
  SPSEC_HEARTBEAT_250MS = 6,
  /* 80h-8Fh: Manufacturer specific cycle time */
  SPSEC_HEARTBEAT_MANUFACTURER_MIN = 0x80,
  SPSEC_HEARTBEAT_MANUFACTURER_MAX = 0x8F
} spsec_heartbeat_timing_t;

/* CAN FD Nominal Bitrate Values */
typedef enum {
  SPSEC_CAN_NOMINAL_1000KBPS = 0,
  SPSEC_CAN_NOMINAL_800KBPS = 1,
  SPSEC_CAN_NOMINAL_500KBPS = 2, /* default */
  SPSEC_CAN_NOMINAL_250KBPS = 3,
  /* A0-FF: manufacturer specific */
  SPSEC_CAN_NOMINAL_MANUFACTURER_MIN = 0xA0,
  SPSEC_CAN_NOMINAL_MANUFACTURER_MAX = 0xFF
} spsec_can_nominal_bitrate_t;

/* CAN FD Data Bitrate Values */
typedef enum {
  SPSEC_CAN_DATA_1MBPS = 0,
  SPSEC_CAN_DATA_2MBPS = 1, /* default */
  SPSEC_CAN_DATA_4MBPS = 2,
  SPSEC_CAN_DATA_5MBPS = 3,
  /* A0-FF: manufacturer specific */
  SPSEC_CAN_DATA_MANUFACTURER_MIN = 0xA0,
  SPSEC_CAN_DATA_MANUFACTURER_MAX = 0xFF
} spsec_can_data_bitrate_t;

/* Key Selector Values (SPsec302 v1.44 §2.7): only base keys are addressed;
 * derived keys never are (SPsec201 v1.38 §2.8). */
typedef enum {
  SPSEC_KEY_SELECTOR_RESERVED = 0,
  SPSEC_KEY_SELECTOR_ZERO_KEY = 1, /* Device Claim Token */
  /* 2-12: Reserved */
  SPSEC_KEY_SELECTOR_SEED_KEY = 13,
  SPSEC_KEY_SELECTOR_INTEGRATOR_KEY = 14,
  SPSEC_KEY_SELECTOR_PROVISIONING_KEY = 15
} spsec_key_selector_t;

/* Error codes in Server Read Initiate, Write Initiate and Write Segment responses (SPsec302 v1.42);
   05h is new and shifts later codes by one. On any error len is zero. */
typedef enum {
  SPSEC_SESS_ERR_NONE = 0x00,
  SPSEC_SESS_ERR_WRITE_FAILURE = 0x01,
  SPSEC_SESS_ERR_REGISTER_NOT_FOUND = 0x02,
  SPSEC_SESS_ERR_BUFFER_TOO_SMALL = 0x03,
  SPSEC_SESS_ERR_WRITE_TOO_LARGE = 0x04,
  SPSEC_SESS_ERR_WRITE_TOO_SMALL = 0x05,
  SPSEC_SESS_ERR_READ_NOT_ALLOWED = 0x06,
  SPSEC_SESS_ERR_WRITE_NOT_ALLOWED = 0x07,
  SPSEC_SESS_ERR_KEY_NOT_ALLOWED = 0x08,
  SPSEC_SESS_ERR_ALREADY_SET = 0x09,
  SPSEC_SESS_ERR_KEY_SET_INCOMPLETE = 0x0A,
  /* 80h-FFh: manufacturer specific */
  SPSEC_SESS_ERR_INTERNAL = 0x80
} spsec_session_err_t;

/* Data plane payload a Participant may send: 48 bytes (SPsec302 v1.42 §1.2); 54 bytes remain after
   the 10 byte Security Stamp, padding FFh sits before the stamp. */
#define SPSEC_DATA_PLANE_MAX_PAYLOAD 48U

/* Largest register data carried by one Read/Write Segment: 64-byte CAN FD
 * frame minus the 8-byte authentication tag. */
#define SPSEC_SESS_MAX_SEGMENT_DATA 56U

/* Register Access Types */
typedef enum {
  SPSEC_ACCESS_READ_ONLY = 0x01,
  SPSEC_ACCESS_WRITE_ONLY = 0x02,
  SPSEC_ACCESS_READ_WRITE = 0x03
} spsec_access_type_t;

/* Security Event Codes (CAN FD specific) */
typedef enum {
  /* Default value */
  SPSEC_NO_SEC_EVENT = 0x0000,

  /* Group 5Exxh – Secure Session Events */
  SPSEC_SESS_HELLO_KEY_NOT_FOUND = 0x5E01,
  SPSEC_SESS_FINISH_AUTH_FAILURE = 0x5E02,
  SPSEC_SESS_RESPONSE_TIMEOUT = 0x5E03,
  SPSEC_SESS_TIMEOUT = 0x5E04,
  SPSEC_SESS_KEY_AUTH_FAILURE = 0x5E05,

  /* Group FExxh – Time Sync Events */
  SPSEC_SYNC_REQ_AUTH_FAILURE = 0xFE00,
  SPSEC_SYNC_REQ_TIMEOUT = 0xFE01,
  SPSEC_SYNC_REFR_AUTH_FAILURE = 0xFE0E,
  SPSEC_SYNC_REFR_TIMEOUT = 0xFE0F,

  /* Group EExxh – Secure Data Plane Events */
  SPSEC_SDP_AUTH_FAILURE = 0xEE00,
  SPSEC_SDP_HB_LOSS_BASE = 0xEF00, /* Add participant ID */

  /* Optional Group DExxh – Data Link Layer Events */
  SPSEC_DLL_RX_OVERRUN = 0xDE01,
  SPSEC_DLL_TX_OVERRUN = 0xDE02,
  SPSEC_DLL_ADRID_GUARD = 0xDE03,
  SPSEC_DLL_DUP_FRAME_IGNORED = 0xDE04
} spsec_security_event_t;

/* Participant ID Constants */
typedef enum {
  SPSEC_SYNC_PARTICIPANT_ID = 0x01,
  SPSEC_DEFAULT_PARTICIPANT_ID = 0x7E,
  SPSEC_CONFIG_PARTICIPANT_ID = 0x7F
} spsec_participant_id_t;

/* Special Values */
typedef enum {
  SPSEC_KEY_ID_INVALID = 0x00000000,
  SPSEC_KEY_ID_RESERVED = (int32_t)0xFFFFFFFF,
  SPSEC_MANUFACTURER_RESET_VALUE = 0x1D04E5E1,     /* 7Fh */
  SPSEC_RESET_UNCOMMISSIONED_VALUE = (int32_t)0xAD04E5E1, /* 7Eh */
  SPSEC_DEVICE_RESET_VALUE = 0x4E5E1205             /* 7Dh */
} spsec_special_values_t;

/* Sync Role Activation Values */
typedef enum {
  SPSEC_SYNC_ROLE_OFF = 0,
  SPSEC_SYNC_ROLE_ON = 1
} spsec_sync_role_t;

/* Data Structures */

/* SPsec Status Register (50h) */
typedef union {
  uint8_t raw;
  struct {
    uint8_t state : 4;    /* Bits 0-3: Current FSA state */
    uint8_t reserved : 3; /* Bits 4-6: Reserved */
    uint8_t alert : 1;    /* Bit 7: Alert flag */
  } bits;
} spsec_status_t;

/* CAN FD Bit Rate Register (7Bh) */
typedef union {
  uint16_t raw;
  struct {
    uint8_t nominal_bitrate; /* Lower 8 bits: nominal bitrate */
    uint8_t data_bitrate;    /* Upper 8 bits: data bitrate */
  } rates;
} spsec_can_fd_bitrate_t;

/* Device Information */
typedef struct {
  uint8_t serial[16]; /* 128-bit MCU serial number */
} spsec_mcu_serial_t;

/* Code Update Capabilities (D0h) */
typedef union {
  uint32_t raw;
  struct {
    uint32_t update_capable : 1; /* Bit 0: Code update capability */
    uint32_t reserved : 23;      /* Bits 1-23: Reserved */
    uint32_t manufacturer : 8;   /* Bits 24-31: Manufacturer specific */
  } bits;
} spsec_code_update_capabilities_t;

/* Security Stamp Structure (CAN FD) */
typedef struct {
  uint16_t timestamp_lsb : 12; /* Bits 0-11: LSB of timestamp */
  uint16_t padding_bytes : 4;  /* Bits 12-15: Number of padding bytes */
  uint64_t auth_tag;           /* Bits 16-79: Authentication tag */
} __attribute__((packed)) spsec_security_stamp_t;

/* Security Event Helpers */
static inline uint16_t spsec_heartbeat_loss_event(uint8_t participant_id) {
  return SPSEC_SDP_HB_LOSS_BASE + participant_id;
}

/* Configuration Helpers */
static inline spsec_can_fd_bitrate_t
spsec_create_bitrate_config(spsec_can_nominal_bitrate_t nominal,
                            spsec_can_data_bitrate_t data_bitrate) {
  spsec_can_fd_bitrate_t config;
  config.rates.nominal_bitrate = (uint8_t)nominal;
  config.rates.data_bitrate = (uint8_t)data_bitrate;
  return config;
}

#endif /* SPSEC_REGISTERS_H */
