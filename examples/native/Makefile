# Build the host (POSIX + mbedTLS) example that drives the keyless core against
# the live public endpoints. Needs mbedTLS dev headers (libmbedtls-dev).
# SPDX-License-Identifier: MIT
CC      ?= cc
CFLAGS  ?= -D_GNU_SOURCE -O2 -Wall -Wextra -std=c99 -I../../src
LDLIBS  ?= -lmbedtls -lmbedx509 -lmbedcrypto

whisper_native: whisper_native.c ../../src/whisper_keyless.c
	$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@

clean:
	rm -f whisper_native

.PHONY: clean
