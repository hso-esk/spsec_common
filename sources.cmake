# spsec_common: transport- and platform-independent SPsec core; set SPSEC_COMMON_DIR before including.
# The includer selects the crypto backend sources (SPSEC_BACKEND_SOURCES).
set(SPSEC_COMMON_SOURCES
    ${SPSEC_COMMON_DIR}/spsec_common.c
    ${SPSEC_COMMON_DIR}/spsec_errors.c
    ${SPSEC_COMMON_DIR}/config.c
    ${SPSEC_COMMON_DIR}/crypto.c
    ${SPSEC_COMMON_DIR}/crypto_backend_registry.c
    ${SPSEC_COMMON_DIR}/crypto_kdf.c
    ${SPSEC_COMMON_DIR}/crypto_kdf_registry.c
    ${SPSEC_COMMON_DIR}/keys.c
    ${SPSEC_COMMON_DIR}/messages_core.c
    ${SPSEC_COMMON_DIR}/messages_handshake.c
    ${SPSEC_COMMON_DIR}/messages_session.c
    ${SPSEC_COMMON_DIR}/messages_register.c
    ${SPSEC_COMMON_DIR}/hal/nvol_storage.c
    ${SPSEC_COMMON_DIR}/hal/nvol_storage_file.c
    ${SPSEC_COMMON_DIR}/hal/nvol_storage_registry.c
    ${SPSEC_COMMON_DIR}/hal/nvol_key_protect.c
    ${SPSEC_COMMON_DIR}/hal/randomgen.c
)
set(SPSEC_COMMON_INCLUDE_DIRS
    ${SPSEC_COMMON_DIR}/include
    ${SPSEC_COMMON_DIR}/hal/include
)
