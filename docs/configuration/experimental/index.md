# Experimental

!!! quote "Changes in sing-box 1.8.0"

    :material-plus: [cache_file](./cache-file/)  
    :material-alert-decagram: [clash_api](./clash-api/)

### Structure

```json
{
  "experimental": {
    "cache_file": {},
    "clash_api": {},
    "v2ray_api": {},
    "tor_unrestricted": false
  }
}
```

### Fields

| Key          | Format                     |
|--------------|----------------------------|
| `cache_file` | [Cache File](./cache-file/) |
| `clash_api`  | [Clash API](./clash-api/)   |
| `v2ray_api`  | [V2Ray API](./v2ray-api/)   |

#### tor_unrestricted

!!! info "podkop-engine r35"

Let a [Tor](/configuration/outbound/tor/) outbound start a program of any name, give it extra arguments, start the pluggable transports of its `torrc`, open the control of Tor to others, and write the log of Tor to a file.

These run as the user of sing-box, often root, and an outbound may come from elsewhere than the rest of the configuration. Without this option such an outbound stays closed: Tor is not started, each connection through it fails with the reason, and a warning names the outbound at the start and in `sing-box check`. The configuration is valid, and everything else runs.

The environment variable `SING_BOX_TOR_UNRESTRICTED=1` does the same.
