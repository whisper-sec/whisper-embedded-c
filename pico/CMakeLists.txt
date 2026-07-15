# whisper-embedded-c - Raspberry Pi Pico SDK INTERFACE libraries.
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 viaGraph B.V. (Whisper Security)
#
# Add to a Pico project (after pico_sdk_init):
#   add_subdirectory(path/to/whisper-embedded-c/pico whisper)
#   target_link_libraries(my_app whisper_keyless_pico)
#
# Two targets:
#   whisper_keyless       - the portable, TLS-agnostic core (RP2040 + RP2350).
#   whisper_keyless_pico  - the core + a Pico W transport (lwIP + mbedTLS over CYW43).

# The portable core: ~1.5 KB of flash, zero static RAM. No malloc, no TLS.
if(NOT TARGET whisper_keyless)
  add_library(whisper_keyless INTERFACE)
  target_sources(whisper_keyless INTERFACE
    ${CMAKE_CURRENT_LIST_DIR}/../src/whisper_keyless.c)
  target_include_directories(whisper_keyless INTERFACE
    ${CMAKE_CURRENT_LIST_DIR}/../src)
endif()

# The Pico W transport. The application must provide lwipopts.h and a
# mbedtls_config.h on its include path (see examples/pico_w for a working set).
add_library(whisper_keyless_pico INTERFACE)
target_sources(whisper_keyless_pico INTERFACE
  ${CMAKE_CURRENT_LIST_DIR}/whisper_transport_pico.c)
target_include_directories(whisper_keyless_pico INTERFACE
  ${CMAKE_CURRENT_LIST_DIR})
target_link_libraries(whisper_keyless_pico INTERFACE
  whisper_keyless
  pico_stdlib
  pico_lwip_mbedtls
  pico_mbedtls
  pico_cyw43_arch_lwip_poll)
