// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only

package base

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// Linux inet_diag.h and sock_diag.h. All fields except the TCP port use the
// native byte order. The kernel includes INET_DIAG_CGROUP_ID with each socket.
const (
	sockDiagByFamily    = 20
	inetDiagCgroupID    = 21
	tcpListenState      = 10
	inetDiagRequestSize = 56 // inet_diag_req_v2
	inetDiagMessageSize = 72 // inet_diag_msg, before its netlink attributes
)

// PID 1 identifies the engine cgroup, and the kernel identifies the cgroup and
// owner of each listening TCP socket. A socket in a login session, another unit
// or a delegated child cgroup cannot confirm the new port. The Server policy
// reserves binding the console port to the engine among its session domains.
func serviceListensOn(ctx context.Context, group uint64, uid uint32, port int) (bool, error) {
	found := false
	for _, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		count, err := engineListeners(ctx, family, group, uid, port)
		if err != nil {
			return false, err
		}
		found = found || count > 0
	}
	return found, nil
}

func engineListeners(ctx context.Context, family byte, group uint64, uid uint32, port int) (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	request := make([]byte, unix.NLMSG_HDRLEN+inetDiagRequestSize)
	order := binary.NativeEndian
	order.PutUint32(request[0:4], uint32(len(request)))
	order.PutUint16(request[4:6], sockDiagByFamily)
	order.PutUint16(request[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	order.PutUint32(request[8:12], 1) // one request on this new socket
	body := request[unix.NLMSG_HDRLEN:]
	body[0], body[1] = family, unix.IPPROTO_TCP
	order.PutUint32(body[4:8], 1<<tcpListenState)
	binary.BigEndian.PutUint16(body[8:10], uint16(port))

	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, err
	}
	count := 0
	buffer := make([]byte, 32768)
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		ready, err := unix.Poll(poll, 2000)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if ready == 0 {
			return 0, errors.New("timed out reading the kernel's TCP listener report")
		}
		n, _, flags, sender, err := unix.Recvmsg(fd, buffer, nil, 0)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return 0, err
		}
		peer, ok := sender.(*unix.SockaddrNetlink)
		if !ok || peer.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
			return 0, errors.New("incomplete or non-kernel TCP listener report")
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return 0, err
		}
		for _, m := range messages {
			if m.Header.Seq != 1 || m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return 0, errors.New("interrupted TCP listener report")
			}
			switch m.Header.Type {
			case unix.NLMSG_DONE, unix.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return 0, errors.New("missing TCP diagnostic status")
				}
				status := int32(order.Uint32(m.Data))
				if status < 0 {
					return 0, syscall.Errno(-status)
				}
				if m.Header.Type != unix.NLMSG_DONE || status != 0 {
					return 0, errors.New("unexpected TCP diagnostic status")
				}
				return count, nil
			case sockDiagByFamily:
				matches, err := engineListener(m.Data, family, group, uid, port)
				if err != nil {
					return 0, err
				}
				if matches {
					count++
				}
			default:
				return 0, errors.New("unexpected TCP diagnostic message")
			}
		}
	}
}

func engineListener(msg []byte, family byte, group uint64, uid uint32, port int) (bool, error) {
	if len(msg) < inetDiagMessageSize || msg[0] != family {
		return false, errors.New("invalid TCP listener report")
	}
	if msg[1] != tcpListenState || int(binary.BigEndian.Uint16(msg[4:6])) != port {
		return false, nil
	}
	if binary.NativeEndian.Uint32(msg[64:68]) != uid {
		return false, fmt.Errorf("port %d has a listener outside the engine account", port)
	}
	for attrs := msg[inetDiagMessageSize:]; len(attrs) >= 4; {
		size := int(binary.NativeEndian.Uint16(attrs[:2]))
		aligned := (size + 3) &^ 3
		if size < 4 || aligned > len(attrs) {
			return false, errors.New("invalid TCP socket attribute")
		}
		if binary.NativeEndian.Uint16(attrs[2:4]) == inetDiagCgroupID {
			if size != 12 || group == 0 || binary.NativeEndian.Uint64(attrs[4:12]) != group {
				return false, fmt.Errorf("port %d has a listener outside the engine service", port)
			}
			return true, nil
		}
		attrs = attrs[aligned:]
	}
	return false, errors.New("the kernel did not identify the listener's control group")
}
