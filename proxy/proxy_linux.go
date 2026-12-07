// Copyright 2026 The tcp-pep-go Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux
// +build linux

//nolint:gosec
package proxy

import (
	"encoding/binary"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	SO_ORIGINAL_DST      = 80
	IP6T_SO_ORIGINAL_DST = 80
)

// GetOriginalDST returns the original destination address of a transparently proxied TCP connection in Linux.
func GetOriginalDST(conn *net.TCPConn) (string, error) {
	// If a fallback destination is explicitly set (e.g. during E2E testing),
	// bypass getsockopt and return the fallback address immediately.
	if dst := getFallbackDst(); dst != "" {
		return dst, nil
	}

	rawConn, err := conn.SyscallConn()
	if err != nil {
		return "", err
	}

	var originalAddr string
	var errGetSockOpt error

	err = rawConn.Control(func(fd uintptr) {
		// Try IPv4 first (uses unix.GetsockoptIPv6Mreq which works across all Linux archs including 386)
		// Struct sockaddr_in (16 bytes) fits in IPv6Mreq.Multiaddr[0:16]:
		// bytes [0:2]=family, [2:4]=port (network byte order), [4:8]=IPv4 address.
		if mreq, gErr := unix.GetsockoptIPv6Mreq(int(fd), unix.SOL_IP, SO_ORIGINAL_DST); gErr == nil {
			ip := net.IP(mreq.Multiaddr[4:8])
			port := int(binary.BigEndian.Uint16(mreq.Multiaddr[2:4]))
			originalAddr = fmt.Sprintf("%s:%d", ip.String(), port)
			return
		}

		// Try IPv6
		if mtuInfo, gErr := unix.GetsockoptIPv6MTUInfo(int(fd), unix.SOL_IPV6, IP6T_SO_ORIGINAL_DST); gErr == nil {
			ip := net.IP(mtuInfo.Addr.Addr[:])
			port := int(binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&mtuInfo.Addr.Port))[:]))
			originalAddr = net.JoinHostPort(ip.String(), fmt.Sprint(port))
			return
		} else {
			errGetSockOpt = gErr
		}
	})

	if err != nil {
		return "", err
	}
	if errGetSockOpt != nil {
		if dst := getFallbackDst(); dst != "" {
			return dst, nil
		}
		return "", fmt.Errorf("getsockopt SO_ORIGINAL_DST failed: %w", errGetSockOpt)
	}
	return originalAddr, nil
}
