//go:build !linux

package mtls

import (
	"errors"
	"net"
)

func unixPeerUID(_ *net.UnixConn) (uint32, error) {
	return 0, errors.New("mtls: SO_PEERCRED is only supported on Linux")
}
