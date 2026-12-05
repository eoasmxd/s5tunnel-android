//go:build linux

package s5core

import (
	"sync"
	"syscall"

	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// newTunLinkEndpoint 将 Android VPN 移交的 L3 TUN 文件描述符（无以太网头）封装为 gVisor 链路端点，并接管其关闭生命周期。
// newTunLinkEndpoint wraps the handed-over Android L3 TUN file descriptor (without Ethernet headers) as a gVisor LinkEndpoint and takes over its close lifecycle.
func newTunLinkEndpoint(tunFD int, mtu uint32) (stack.LinkEndpoint, func(), error) {
	linkEP, err := fdbased.New(&fdbased.Options{
		FDs:            []int{tunFD},
		MTU:            mtu,
		EthernetHeader: false,
	})
	if err != nil {
		_ = syscall.Close(tunFD)
		return nil, nil, err
	}

	var closeOnce sync.Once
	closeFD := func() {
		closeOnce.Do(func() {
			_ = syscall.Close(tunFD)
		})
	}
	return linkEP, closeFD, nil
}

func closeRawFD(fd int) {
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
}
