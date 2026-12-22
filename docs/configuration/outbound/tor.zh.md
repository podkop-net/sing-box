### 结构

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

  ... // 拨号字段
}
```

!!! info ""

    默认安装不包含嵌入式 Tor, 参阅 [安装](/zh/installation/build-from-source/#构建标记)。

!!! info "podkop-engine r35"

    Tor 与 sing-box 并行启动，不会阻塞 sing-box 的启动：只有经过此出站的连接会等待它，最长为一次连接允许的时间；Tor 未就绪时连接失败，绝不会改走其他路径。

    Tor 退出或无法启动时，会在 5 秒后重新启动，之后每次的等待时间加倍，最长一分钟。

    Tor 随 sing-box 一起结束，sing-box 被强制终止时也是如此。

### 字段

#### executable_path

Tor 可执行文件路径

如果设置，将覆盖嵌入式 Tor。

名称不是 `tor` 的程序需要 [tor_unrestricted](/zh/configuration/experimental/#tor_unrestricted)：未设置时此出站保持关闭。

#### extra_args

启动 Tor 时传递的附加参数列表。

需要 [tor_unrestricted](/zh/configuration/experimental/#tor_unrestricted)：未设置时此出站保持关闭。

#### data_directory

==推荐==

Tor 的数据目录。

如未设置，每次启动都需要长时间。

目录不存在时会被创建，并带有一个空的 `torrc`，且永远不会被删除。如未设置，则使用临时目录，直到 sing-box 结束。

#### torrc

torrc 参数表。

参阅 [tor(1)](https://linux.die.net/man/1/tor)。

Tor 不接受的选项会使此出站无法工作，日志会给出原因。

会启动程序（`exec`）的 `ClientTransportPlugin` 或 `ServerTransportPlugin`，允许他人控制 Tor 的选项（`ControlPort`、`ControlSocket`、`HashedControlPassword`、`CookieAuthentication`），以及写入文件的 `Log`，需要 [tor_unrestricted](/zh/configuration/experimental/#tor_unrestricted)：未设置时此出站保持关闭。

`Socks5Proxy`、`Socks5ProxyUsername`、`Socks5ProxyPassword` 和 `DisableNetwork` 由 sing-box 设置，在此处会被忽略。

### 拨号字段

参阅 [拨号字段](/zh/configuration/shared/dial/)。
