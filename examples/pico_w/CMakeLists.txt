# Pico W example for whisper-embedded-c (keyless Whisper identity checks over TLS).
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 viaGraph B.V. (Whisper Security)
cmake_minimum_required(VERSION 3.13)

include(pico_sdk_import.cmake)
project(whisper_pico_w C CXX ASM)
set(CMAKE_C_STANDARD 11)
pico_sdk_init()

add_executable(whisper_pico_w main.c)

# wifi credentials come from -DWIFI_SSID=... -DWIFI_PASSWORD=... at configure time.
target_compile_definitions(whisper_pico_w PRIVATE
    WIFI_SSID=\"${WIFI_SSID}\"
    WIFI_PASSWORD=\"${WIFI_PASSWORD}\")

# this dir provides lwipopts.h, mbedtls_config.h, ca_roots.h
target_include_directories(whisper_pico_w PRIVATE ${CMAKE_CURRENT_LIST_DIR})

# the whisper INTERFACE libraries (core + Pico W transport)
add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/../../pico whisper)

target_link_libraries(whisper_pico_w
    whisper_keyless_pico
    pico_stdlib)

pico_enable_stdio_usb(whisper_pico_w 1)
pico_add_extra_outputs(whisper_pico_w)
