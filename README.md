# whisper-embedded-c

Keyless Whisper agent-identity checks for microcontrollers. A tiny, portable,
dependency-free C99 core: **no malloc, no TLS of its own** (~1.5 KB of flash, zero
static RAM). It verifies a Whisper identity, resolves an address over DoH, and
fetches RDAP, all **keyless**: no account, no API key. The device's own secret key
(RP2350 OTP, NXP SE050) never enters this library.

```c
whisper_transport_t t = { .ctx = tls, .https_request = whisper_pico_https };
whisper_verify_t v;
whisper_verify(&t, "gateway.demo.agents.whisper.online", &v);
// v.is_whisper_agent, v.dane_ok, v.jws_ok  <- a DANE-anchored yes/no, on an MCU
```

The core does the protocol work (build the request, parse the answer). You supply
one function, `https_request`, bound to whatever TLS stack your platform already
has. Two are included and one is build-proven:

| Platform | Transport | TLS | Status |
|---|---|---|---|
| **Raspberry Pi Pico W** (RP2040 / RP2350) | `whisper_pico_https` | lwIP + mbedTLS (CYW43) | example firmware **builds** (`.uf2`) |
| **NXP MCUXpresso** (Cortex-M) | `whisper_mcux_https` | lwIP + wolfSSL, key in **SE050** | integration + component |
| **Host** (Linux/macOS) | `whisper_native.c` | mbedTLS | **runs** against the live endpoints |

## Why keyless on an MCU

The whole cost of a keyless check is the TLS engine you already ship. Whisper's
verify surface is a single HTTPS GET returning a DANE-anchored verdict, so any
device with a TLS client can prove another device's identity, or its OWN server's,
with no account and no secret. See <https://embed.whisper.online>.

## The core API

```c
whisper_err_t whisper_verify(const whisper_transport_t *t, const char *id,
                             whisper_verify_t *out);           // GET /verify-identity/<id>
whisper_err_t whisper_resolve_aaaa(const whisper_transport_t *t, const char *fqdn,
                                   uint8_t addr16[16]);        // DoH, RFC 8484
whisper_err_t whisper_rdap(const whisper_transport_t *t, const char *addr,
                           char *buf, size_t cap, size_t *len);
```

`id` is an fqdn or a `/128`. Everything is fixed-buffer and bounds-checked: liberal
in what it accepts off the wire, conservative in what it emits.

## Try it on a host (real endpoints)

```sh
sudo apt-get install -y libmbedtls-dev
cd examples/native && make
./whisper_native <fqdn-or-/128> [doh-fqdn]
# verify  ...agents.whisper.online   is_agent=1 dane_ok=1 jws_ok=1
# resolve ...agents.whisper.online   AAAA=2a04:2a01:...
```

## Raspberry Pi Pico W

```sh
cd examples/pico_w
PICO_SDK_PATH=/path/to/pico-sdk cmake -B build -DPICO_BOARD=pico_w \
    -DWIFI_SSID=myssid -DWIFI_PASSWORD=mypass
cmake --build build          # -> build/whisper_pico_w.uf2, drag onto the Pico W
```

`add_subdirectory(whisper-embedded-c/pico)` gives you two INTERFACE libraries:
`whisper_keyless` (just the core) and `whisper_keyless_pico` (core + the Pico W
transport). The RP2350's OTP can hold the device's own identity key.

## NXP MCUXpresso (lwIP + wolfSSL + SE050)

```cmake
include(path/to/whisper-embedded-c/mcuxpresso/CMakeLists.txt)
whisper_add(${MCUX_SDK_PROJECT_NAME})
```

Create a `WOLFSSL_CTX` with your CA, pass it as the transport ctx, and the same
core runs. The device's identity key stays in the **SE050**: only its public key is
ever read out (`whisper_se050.h`), and Whisper derives the device's `/128` from it,
so the private key never leaves the chip.

## Trust anchors

`examples/pico_w/ca_roots.h` bundles the Let's Encrypt / ISRG X1 + X2 roots that
Whisper's certificate chain uses. Point a DoH resolver at one whose root you trust
(the example uses a public RFC 8484 resolver).

## Footprint

The core, `-Os`, freestanding:

| Target | flash (text) | RAM |
|---|---|---|
| Cortex-M0+ (RP2040) | 1473 B | 0 |
| Cortex-M33 (RP2350) | 1501 B | 0 |
| Cortex-M4 (NXP) | 1505 B | 0 |

## Layout

```
whisper-embedded-c/
├── src/whisper_keyless.{c,h}     the portable, TLS-agnostic core
├── pico/                         Pico SDK INTERFACE library + transport
├── mcuxpresso/                   MCUXpresso component + wolfSSL transport + SE050 hook
└── examples/
    ├── native/                   host mbedTLS example (runs against live endpoints)
    └── pico_w/                   Pico W example firmware
```

## Links

- Whisper for embedded systems: <https://embed.whisper.online>
- The Whisper CLI (Linux-class devices): <https://github.com/whisper-sec/whisper-cli>

## License

MIT. See [LICENSE](LICENSE).
