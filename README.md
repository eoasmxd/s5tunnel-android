# S5Tunnel Android

English | [简体中文](README.zh.md)

The Android client for [S5Tunnel](https://github.com/eoasmxd/s5tunnel) (Android 8.0+ / API 26+), built for secure remote access to private networks (Home Assistant, Vaultwarden, NAS, router admin panels, etc.). It syncs `pac.ini` rules from `S5Tunnel Server` and routes only matching IPv4 subnets and domains through the tunnel while keeping direct internet traffic outside the VPN.

---

## Quick Start

1. Deploy and start `S5Tunnel Server` (`s5ts`, see [S5Tunnel](https://github.com/eoasmxd/s5tunnel)).
2. Install the APK on your Android device and fill in:
   - **Server Address**: e.g. `home.yourdomain.com` or server IP
   - **Server Port**: e.g. `3017`
   - **TLS SNI (Optional)**: hostname sent in TLS SNI; defaults to Server Address when empty
   - **Token**: matching `token` in `s5ts.ini` (leave empty if none is configured)
   - **Local PAC Rules (Optional)**: leave empty to use server PAC rules only (unmatched traffic defaults to direct), or add local IPv4 / CIDR / domain / `[proxy]` / `[direct]` rules
   - **Upstream DNS & Force Custom DNS**: when domain rules are active, uses system DNS by default and falls back to custom DNS if unavailable, or always uses custom DNS when forced
   - **Verify Server TLS Certificate**: keep disabled for `s5ts` self-signed certificates; enable when using a trusted CA-signed domain certificate
3. Tap **Connect**, grant VPN permission, and access private services by IP or private domain (e.g. `http://192.168.1.100:8123` or `http://ha.home.arpa:8123`).

---

## Limitations

- Supports **IPv4 TCP** forwarding and PAC-based DNS/FakeIP domain routing; non-DNS UDP and LAN broadcast discovery (mDNS/SSDP) are not supported.

---

## Build from Source

### Prerequisites

- Go `1.23+`, `gomobile` / `gobind`
- JDK `17` (or `21`), Android SDK (API `35`), Android NDK, Gradle `8.9`

### Commands

```bash
# 1. Resolve Go dependencies
cd core
go mod tidy

# 2. Build s5core.aar
mkdir -p ../app/libs
gomobile bind -v -target=android/arm64,android/arm -androidapi 26 -ldflags "-s -w" -o ../app/libs/s5core.aar .

# 3. Build Debug APK
cd ..
gradle assembleDebug
```

---

## License

Licensed under the MIT License. See [LICENSE](LICENSE) for details.
