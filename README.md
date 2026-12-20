# S5Tunnel Android

English | [简体中文](README.zh.md)

The Android 8.0+ client for [S5Tunnel](https://github.com/eoasmxd/s5tunnel), built for secure remote access to private networks. It routes only private network traffic through the tunnel while keeping regular internet traffic direct.

---

## Quick Start

1. Deploy and start `S5Tunnel Server`.
2. Install the APK and configure:
   - **Servers**: Tap **+ Add** and fill in name, server address, server port, and optional `TLS SNI`, `Token`, and certificate verification. Multiple servers can be toggled and reordered.
   - **Advanced Options**: Optionally adjust local PAC rules, custom DNS and force switch, fail threshold, and probe interval.
3. Tap **Connect**, grant VPN permission, and access private services by internal IP or domain.

---

## Limitations

- Supports **IPv4 TCP** forwarding and PAC-based DNS/FakeIP domain routing; non-DNS UDP and LAN broadcast discovery (mDNS/SSDP) are not supported.

---

## Build from Source

### Prerequisites

- Go `1.27+`, `gomobile` / `gobind`
- JDK `17`, Android SDK API `35`, Android NDK

### Commands

```bash
# Build via Makefile (run go mod tidy inside core first)
make debug      # Build Debug APK
make release    # Build Release APK
```

Or step by step:

```bash
cd core
go mod tidy
mkdir -p ../app/libs
gomobile bind -v -target=android/arm64,android/arm -androidapi 26 -ldflags "-s -w" -o ../app/libs/s5core.aar .
cd ..
./gradlew assembleDebug
```

---

## License

Licensed under the MIT License. See [LICENSE](LICENSE) for details.
