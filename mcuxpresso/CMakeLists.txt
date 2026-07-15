# whisper-embedded-c - NXP MCUXpresso integration.
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 viaGraph B.V. (Whisper Security)
#
# Add the whisper keyless core + the MCUXpresso (lwIP + wolfSSL) transport to your
# application target. Include this from your project's CMakeLists:
#
#   include(path/to/whisper-embedded-c/mcuxpresso/CMakeLists.txt)
#   whisper_add(${MCUX_SDK_PROJECT_NAME})
#
# Your project must already provide the lwIP and wolfSSL middleware (both are
# stock MCUXpresso components) and load a CA into the WOLFSSL_CTX you pass as the
# transport ctx. The device's identity key stays in the SE050 (whisper_se050.h).

set(WHISPER_EMBEDDED_C_DIR ${CMAKE_CURRENT_LIST_DIR}/..)

function(whisper_add target)
  target_sources(${target} PRIVATE
    ${WHISPER_EMBEDDED_C_DIR}/src/whisper_keyless.c
    ${CMAKE_CURRENT_LIST_DIR}/whisper_transport_mcux.c)
  target_include_directories(${target} PRIVATE
    ${WHISPER_EMBEDDED_C_DIR}/src
    ${CMAKE_CURRENT_LIST_DIR})
endfunction()
