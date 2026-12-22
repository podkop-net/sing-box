---
icon: material/new-box
---

!!! question "Since sing-box 1.13.0"

### Structure

```json
{
  "type": "naive",
  "tag": "naive-out",

  "server": "127.0.0.1",
  "server_port": 443,
  "username": "sekai",
  "password": "password",
  "insecure_concurrency": 0,
  "extra_headers": {},
  "stream_receive_window": "",
  "udp_over_tcp": false | {},
  "quic": false,
  "quic_congestion_control": "",
  "quic_session_receive_window": "",
  "tls": {},

  ... // Dial Fields
}
```

!!! warning "Platform Support"

    NaiveProxy outbound is only available on Apple platforms, Android, Windows and certain Linux builds.

    **Official Release Build Variants:**

    | Build Variant | Platforms | Description |
    |---------------|-----------|-------------|
    | (no suffix) | Linux amd64/arm64 | purego build, `libcronet.so` included |
    | `-glibc` | Linux 386/amd64/arm/arm64/mipsle/mips64le/riscv64/loong64 | CGO build, dynamically linked with glibc, requires glibc >= 2.31 (loong64: >= 2.36) |
    | `-musl` | Linux 386/amd64/arm/arm64/mipsle/riscv64/loong64 | CGO build, statically linked with musl |
    | (no suffix) | Windows amd64/arm64 | purego build, `libcronet.dll` included |

    For Linux, choose the glibc or musl variant based on your distribution's libc type.

    **Runtime Requirements:**

    - **Linux purego**: `libcronet.so` must be in the same directory as the sing-box binary or in system library path
    - **Windows**: `libcronet.dll` must be in the same directory as `sing-box.exe` or in a directory listed in `PATH`

    For self-built binaries, see [Build from source](/installation/build-from-source/#with_naive_outbound).

### Fields

#### server

==Required==

The server address.

#### server_port

==Required==

The server port.

#### username

Authentication username.

#### password

Authentication password.

#### insecure_concurrency

Number of concurrent tunnel connections. Multiple connections make the tunneling easier to detect through traffic analysis, which defeats the purpose of NaiveProxy's design to resist traffic analysis.

podkop-engine: `4` at most, more is lowered to it with a warning. Each connection is a network stack of its own.

#### extra_headers

Extra headers to send in HTTP requests.

#### stream_receive_window

The flow control window.

When `quic` is enabled, it sets the initial QUIC stream receive window, and `6 MB` is used by default.

Otherwise, it sets the HTTP/2 session receive window, the stream receive window is set to half of it, and `4 MB` is used by default on iOS, `128 MB` on other platforms.

podkop-engine: without this option the HTTP/2 windows follow the memory of the system. The session window is half of the memory available when the outbound is created, at least `8 MB` and at most `64 MB`. Where an eighth of the available memory is more than that, which begins at `512 MB`, it is the eighth, at most `128 MB`. `insecure_concurrency` divides the memory, but the limits are for each connection. The stream window is a sixteenth of the session window, between `1 MB` and `8 MB`. Up to seven downloads that nobody reads (three with a session window of `8 MB`) leave the others alone. From the next one on, the one that has not been read for longest is closed, if it has not been read for 30 seconds. 10 seconds are enough when nothing has arrived for as long while a new connection waits.

A window set here keeps the meaning above, but is at most half of the memory available. A stream then takes half of the session, so two downloads that nobody reads block the others. One of them is closed only when nothing has arrived for 10 seconds while a new connection waits. The same holds for the default windows of `quic`.

Every NaiveProxy outbound has windows of its own, chosen as if it were the only one, and nothing bounds the sum of them.

#### udp_over_tcp

UDP over TCP protocol settings.

See [UDP Over TCP](/configuration/shared/udp-over-tcp/) for details.

#### quic

Use QUIC instead of HTTP/2.

#### quic_congestion_control

QUIC congestion control algorithm.

| Algorithm | Description |
|-----------|-------------|
| `bbr` | BBR |
| `bbr2` | BBRv2 |
| `cubic` | CUBIC |
| `reno` | New Reno |

`cubic` is used by default (the default of Chromium, which NaiveProxy is based on).

#### quic_session_receive_window

!!! note ""

    Only used when `quic` is enabled.

The initial QUIC session receive window.

`15 MB` is used by default.

#### tls

==Required==

TLS configuration, see [TLS](/configuration/shared/tls/#outbound).

Only `server_name`, `certificate`, `certificate_path` and `ech` are supported.

Self-signed certificates change traffic behavior significantly, which defeats the purpose of NaiveProxy's design to resist traffic analysis, and should not be used in production.

### Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details.
