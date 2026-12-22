# 实验性

!!! quote "sing-box 1.8.0 中的更改"

    :material-plus: [cache_file](./cache-file/)  
    :material-alert-decagram: [clash_api](./clash-api/)

### 结构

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

### 字段

| 键            | 格式                       |
|--------------|--------------------------|
| `cache_file` | [缓存文件](./cache-file/)     |
| `clash_api`  | [Clash API](./clash-api/) |
| `v2ray_api`  | [V2Ray API](./v2ray-api/) |

#### tor_unrestricted

!!! info "podkop-engine r35"

允许 [Tor](/zh/configuration/outbound/tor/) 出站启动任意名称的程序、传递附加参数、启动其 `torrc` 中的可插拔传输，向他人开放 Tor 的控制端口，并将 Tor 的日志写入文件。

这些程序以 sing-box 的用户身份运行，通常是 root，而出站可能来自配置其余部分以外的地方。未设置此选项时，这样的出站保持关闭：不会启动 Tor，经过它的每个连接都会失败并给出原因，启动时和 `sing-box check` 中会有一条警告指出该出站。配置仍然有效，其余部分正常运行。

环境变量 `SING_BOX_TOR_UNRESTRICTED=1` 的作用相同。
