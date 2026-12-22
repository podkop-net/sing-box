### Structure

```json
{
  "type": "tor",
  "tag": "tor-out",
  
  "executable_path": "/usr/bin/tor",
  "extra_args": [],
  "data_directory": "$HOME/.cache/tor",
  "torrc": {
    "ClientOnly": 1
  },

  ... // Dial Fields
}
```

!!! info ""

    Embedded Tor is not included by default, see [Installation](/installation/build-from-source/#build-tags).

!!! info "podkop-engine r35"

    Tor is started beside sing-box and does not hold its start: only what goes through this outbound waits for it, for as long as a connect may take, and fails while Tor is not ready. It never goes another way.

    A Tor that ends, or that does not start, is started again after 5 seconds, then after twice as long each time, up to a minute.

    Tor ends with sing-box, also when sing-box is killed.

### Fields

#### executable_path

The path to the Tor executable.

Embedded Tor will be ignored if set.

A program that is not named `tor` needs [tor_unrestricted](/configuration/experimental/#tor_unrestricted): without it this outbound stays closed.

#### extra_args

List of extra arguments passed to the Tor instance when started.

Need [tor_unrestricted](/configuration/experimental/#tor_unrestricted): without it this outbound stays closed.

#### data_directory

==Recommended==

The data directory of Tor.

Each start will be very slow if not specified.

The directory is created if it does not exist, with an empty `torrc`, and is never removed. If not specified, a temporary directory is used until sing-box ends.

#### torrc

Map of torrc options.

See [tor(1)](https://linux.die.net/man/1/tor) for details.

An option that Tor does not accept keeps this outbound from working; the log tells it.

A `ClientTransportPlugin` or `ServerTransportPlugin` that starts a program (`exec`), the options that let others control Tor (`ControlPort`, `ControlSocket`, `HashedControlPassword`, `CookieAuthentication`), and a `Log` to a file, need [tor_unrestricted](/configuration/experimental/#tor_unrestricted): without it this outbound stays closed.

`Socks5Proxy`, `Socks5ProxyUsername`, `Socks5ProxyPassword` and `DisableNetwork` are set by sing-box and are ignored here.

### Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details.
