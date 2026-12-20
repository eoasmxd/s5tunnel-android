# S5Tunnel Android

[English](README.md) | 简体中文

[S5Tunnel](https://github.com/eoasmxd/s5tunnel) 的 Android 8.0+ 客户端，用于远程安全访问私有内网服务。连接后按分流规则仅代理内网流量，日常上网保持直连。

---

## 快速使用

1. 部署并启动 `S5Tunnel Server` 服务端。
2. 安装 APK 后按需配置：
   - **服务端列表**：点击 **+ 添加**，填写名称、服务端地址、服务端端口，以及可选的 `TLS SNI`、`Token` 与证书校验开关；支持多服务端启停与排序。
   - **高级选项**：按需调整本地 PAC 规则、自定义 DNS 与强制开关、失败阈值及探活间隔。
3. 点击 **连接** 并授予系统 VPN 权限，即可直接通过内网 IP 或域名访问。

---

## 限制说明

- 支持 **IPv4 TCP** 转发与基于 PAC 的 DNS/FakeIP 域名分流，暂不支持业务 UDP 与 mDNS / SSDP 局域网广播发现。

---

## 本地构建

### 依赖环境

- Go `1.27+`、`gomobile` / `gobind`
- JDK `17`、Android SDK API `35`、Android NDK

### 编译命令

```bash
# 使用 Makefile 一键构建（需先在 core 目录执行 go mod tidy）
make debug      # 构建 Debug APK
make release    # 构建 Release APK
```

或分步执行：

```bash
cd core
go mod tidy
mkdir -p ../app/libs
gomobile bind -v -target=android/arm64,android/arm -androidapi 26 -ldflags "-s -w" -o ../app/libs/s5core.aar .
cd ..
./gradlew assembleDebug
```

---

## 开源协议

本项目采用 MIT License 协议开源，详见 [LICENSE](LICENSE)。
