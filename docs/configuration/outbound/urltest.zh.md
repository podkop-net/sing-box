### 结构

```json
{
  "type": "urltest",
  "tag": "auto",
  
  "outbounds": [
    "proxy-a",
    "proxy-b",
    "proxy-c"
  ],
  "fallbacks": [
    "backup-a",
    "backup-b"
  ],
  "url": "",
  "download_url": "",
  "interval": "",
  "tolerance": 50,
  "idle_timeout": "",
  "interrupt_exist_connections": false
}
```

### 字段

#### outbounds

==必填==

用于测试的出站标签列表。

#### fallbacks

!!! info "podkop-engine r10"

备用出站的标签列表，当 `outbounds` 中没有可用的出站时按此顺序使用。

备用出站与 `outbounds` 一起在每个测试间隔进行测试。该组按容差选择 `outbounds` 中最快的出站；只有当它们都未通过测试时，
才选择列表中第一个通过测试的备用出站，而不考虑延迟。一旦 `outbounds` 中有出站重新通过测试，该组就会回到它。
在组成员列表（Clash API 的 `all`）中，备用出站排在 `outbounds` 之后。启用下载测试（`download_url`）时，
与其他出站一样，备用出站需先通过下载测试，该组才会切换到它。

备用出站不能与 `outbounds` 或 `fallbacks` 中的标签重复。

#### url

用于测试的链接。默认使用 `https://www.gstatic.com/generate_204`。

#### download_url

!!! info "podkop-engine r10"

下载测试的 URL。该组在切换到某个成员之前，会通过该成员从此 URL 下载 64 KiB；下载中途停止的成员会被跳过，直到它有下一次测试结果。
此 URL 必须提供至少 64 KiB 的内容，或声明更短的长度。

| 值                  | 下载测试                                                       |
|--------------------|------------------------------------------------------------|
| （未设置）              | 使用环境变量 `SING_BOX_URLTEST_DOWNLOAD_URL` 中的 URL，没有该变量时关闭 |
| `""`               | 对此组关闭                                                      |
| `http`/`https` URL | 使用此 URL                                                    |

#### interval

测试间隔。 默认使用 `3m`。

#### tolerance

以毫秒为单位的测试容差。 默认使用 `50`。

正在使用的出站有响应时，不会切换到最近一次测试比它的早超过 `interval` 加 15 秒的出站：
这样的延迟不是同一时间测得的（podkop-engine）。

#### idle_timeout

空闲超时。默认使用 `30m`。

#### interrupt_exist_connections

当选定的出站发生更改时，中断现有连接。

仅入站连接受此设置影响，内部连接将始终被中断。