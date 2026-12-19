# S5Tunnel Android

[English](README.md) | 简体中文

[S5Tunnel](https://github.com/eoasmxd/s5tunnel) 的 Android 客户端（Android 8.0+ / API 26+），用于远程安全访问私有内网服务（Home Assistant、Vaultwarden、NAS、路由器后台等）。连接时自动拉取服务端 `pac.ini` 分流规则并融合本地规则，仅将命中的 IPv4 网段与域名送入隧道，公网直连流量不经过 VPN。

---

## 快速使用

1. 部署并启动 `S5Tunnel Server`（`s5ts`，参见 [S5Tunnel](https://github.com/eoasmxd/s5tunnel)）。
2. 在手机上安装 APK，打开后填写：
   - **服务端地址**：例如 `home.yourdomain.com` 或服务器 IP
   - **服务端端口**：例如 `3017`
   - **TLS SNI（可选）**：连接服务端时发送的 SNI 主机名，留空默认跟随服务端地址
   - **认证密码（Token）**：与服务端 `s5ts.ini` 一致（服务端未设置时可留空）
   - **本地 PAC 规则（可选）**：留空即仅使用服务端分流规则（未命中默认直连）；也可按行补充 IPv4、CIDR、域名或 `[proxy]` / `[direct]` 分段
   - **上游 DNS 与强制自定义 DNS**：启用域名分流时，默认优先使用当前物理网络系统 DNS（取不到时回退所填 DNS）；勾选“强制使用自定义 DNS”则始终使用所填 DNS
   - **校验服务端 TLS 证书**：使用自签名证书时保持关闭；配置了受信任域名证书时建议开启
3. 点击 **连接** 并授予系统 VPN 权限，即可通过内网 IP 或内网域名直接访问（例如 `http://192.168.1.100:8123` 或 `http://ha.home.arpa:8123`）。

---

## 限制说明

- 支持 **IPv4 TCP** 转发与基于 PAC 的 DNS/FakeIP 域名分流；暂不支持业务 UDP 与 mDNS / SSDP 局域网广播发现。

---

## 本地构建

### 依赖环境

- Go `1.23+`、`gomobile` / `gobind`
- JDK `17`（或 `21`）、Android SDK（API `35`）、Android NDK、Gradle `8.9`

### 编译命令

```bash
# 1. 拉取 Go 依赖
cd core
go mod tidy

# 2. 编译 s5core.aar
mkdir -p ../app/libs
gomobile bind -v -target=android/arm64,android/arm -androidapi 26 -ldflags "-s -w" -o ../app/libs/s5core.aar .

# 3. 构建 Debug APK
cd ..
gradle assembleDebug
```

---

## 开源协议

本项目采用 MIT License 协议开源，详见 [LICENSE](LICENSE)。
