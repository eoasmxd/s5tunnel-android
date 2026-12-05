//go:build !linux

package s5core

import (
	"errors"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func newTunLinkEndpoint(tunFD int, mtu uint32) (stack.LinkEndpoint, func(), error) {
	return nil, nil, errors.New("TUN endpoint is only supported on Linux/Android")
}

func closeRawFD(fd int) {}
