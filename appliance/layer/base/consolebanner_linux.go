// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

//go:build linux

package base

import (
	"encoding/binary"
	"net"
	"slices"
	"syscall"
	"unsafe"
)

type ipv4DefaultRoute struct {
	oif    int
	metric uint32
}

// readDefaultRouteInterfaces returns interface names carrying IPv4 default routes in RT_TABLE_MAIN,
// ordered by ascending route metric. It queries the kernel over rtnetlink (RTM_GETROUTE), which
// olivares_firstboot_t already holds (FBOOT-104), without touching /proc/net/route.
func readDefaultRouteInterfaces() ([]string, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)

	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, sa); err != nil {
		return nil, err
	}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 2})

	req := make([]byte, syscall.SizeofNlMsghdr+syscall.SizeofRtMsg)
	hdr := (*syscall.NlMsghdr)(unsafe.Pointer(&req[0]))
	hdr.Len = uint32(len(req))
	hdr.Type = syscall.RTM_GETROUTE
	hdr.Flags = syscall.NLM_F_REQUEST | syscall.NLM_F_DUMP
	hdr.Seq = 1
	rtm := (*syscall.RtMsg)(unsafe.Pointer(&req[syscall.SizeofNlMsghdr]))
	rtm.Family = syscall.AF_INET

	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}

	buf := make([]byte, 64*1024)
	var routes []ipv4DefaultRoute
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return nil, err
		}
		if n <= 0 {
			break
		}
		chunk, done, err := parseIPv4DefaultRoutes(buf[:n])
		if err != nil {
			return nil, err
		}
		routes = append(routes, chunk...)
		if done {
			break
		}
	}
	if len(routes) == 0 {
		return nil, nil
	}
	slices.SortFunc(routes, func(a, b ipv4DefaultRoute) int {
		if a.metric != b.metric {
			if a.metric < b.metric {
				return -1
			}
			return 1
		}
		return a.oif - b.oif
	})
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	byIndex := make(map[int]string, len(ifaces))
	for _, iface := range ifaces {
		byIndex[iface.Index] = iface.Name
	}
	seen := make(map[string]bool, len(routes))
	var out []string
	for _, r := range routes {
		name := byIndex[r.oif]
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out, nil
}

// parseIPv4DefaultRoutes extracts IPv4 unicast default routes (0.0.0.0/0) in RT_TABLE_MAIN from one
// rtnetlink dump datagram.
func parseIPv4DefaultRoutes(data []byte) (routes []ipv4DefaultRoute, done bool, err error) {
	msgs, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return nil, false, err
	}
	for _, msg := range msgs {
		switch msg.Header.Type {
		case syscall.NLMSG_DONE:
			return routes, true, nil
		case syscall.NLMSG_ERROR:
			return routes, true, nil
		case syscall.RTM_NEWROUTE:
		default:
			continue
		}
		if len(msg.Data) < syscall.SizeofRtMsg {
			continue
		}
		rtm := (*syscall.RtMsg)(unsafe.Pointer(&msg.Data[0]))
		if rtm.Family != syscall.AF_INET || rtm.Dst_len != 0 || rtm.Table != syscall.RT_TABLE_MAIN || rtm.Type != syscall.RTN_UNICAST {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&msg)
		if err != nil {
			continue
		}
		var oif int
		var metric uint32
		for _, attr := range attrs {
			switch attr.Attr.Type {
			case syscall.RTA_OIF:
				if len(attr.Value) >= 4 {
					oif = int(binary.NativeEndian.Uint32(attr.Value[:4]))
				}
			case syscall.RTA_PRIORITY:
				if len(attr.Value) >= 4 {
					metric = binary.NativeEndian.Uint32(attr.Value[:4])
				}
			}
		}
		if oif > 0 {
			routes = append(routes, ipv4DefaultRoute{oif: oif, metric: metric})
		}
	}
	return routes, false, nil
}
