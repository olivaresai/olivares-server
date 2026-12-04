// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

//go:build linux

package base

import (
	"encoding/binary"
	"slices"
	"syscall"
	"testing"
	"unsafe"
)

func buildTestRouteMsg(family, dstLen, table, rtype uint8, oif uint32, hasMetric bool, metric uint32) []byte {
	attrLen := 8 // RTA_OIF: 4-byte header + 4-byte u32
	if hasMetric {
		attrLen += 8 // RTA_PRIORITY: 4-byte header + 4-byte u32
	}
	total := syscall.SizeofNlMsghdr + syscall.SizeofRtMsg + attrLen
	buf := make([]byte, total)
	hdr := (*syscall.NlMsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Len = uint32(total)
	hdr.Type = syscall.RTM_NEWROUTE
	rtm := (*syscall.RtMsg)(unsafe.Pointer(&buf[syscall.SizeofNlMsghdr]))
	rtm.Family = family
	rtm.Dst_len = dstLen
	rtm.Table = table
	rtm.Type = rtype

	off := syscall.SizeofNlMsghdr + syscall.SizeofRtMsg
	binary.NativeEndian.PutUint16(buf[off:off+2], 8)
	binary.NativeEndian.PutUint16(buf[off+2:off+4], syscall.RTA_OIF)
	binary.NativeEndian.PutUint32(buf[off+4:off+8], oif)
	if hasMetric {
		off += 8
		binary.NativeEndian.PutUint16(buf[off:off+2], 8)
		binary.NativeEndian.PutUint16(buf[off+2:off+4], syscall.RTA_PRIORITY)
		binary.NativeEndian.PutUint32(buf[off+4:off+8], metric)
	}
	return buf
}

func TestParseIPv4DefaultRoutes(t *testing.T) {
	var payload []byte
	// Non-default route (dstLen=24): ignored.
	payload = append(payload, buildTestRouteMsg(syscall.AF_INET, 24, syscall.RT_TABLE_MAIN, syscall.RTN_UNICAST, 2, true, 10)...)
	// Non-main table: ignored.
	payload = append(payload, buildTestRouteMsg(syscall.AF_INET, 0, syscall.RT_TABLE_LOCAL, syscall.RTN_UNICAST, 3, true, 10)...)
	// IPv6 default route: ignored.
	payload = append(payload, buildTestRouteMsg(syscall.AF_INET6, 0, syscall.RT_TABLE_MAIN, syscall.RTN_UNICAST, 4, true, 10)...)
	// Default IPv4 route metric 200 on ifindex 5.
	payload = append(payload, buildTestRouteMsg(syscall.AF_INET, 0, syscall.RT_TABLE_MAIN, syscall.RTN_UNICAST, 5, true, 200)...)
	// Default IPv4 route metric 100 on ifindex 6.
	payload = append(payload, buildTestRouteMsg(syscall.AF_INET, 0, syscall.RT_TABLE_MAIN, syscall.RTN_UNICAST, 6, true, 100)...)
	// NLMSG_DONE terminator.
	doneMsg := make([]byte, syscall.SizeofNlMsghdr)
	hdr := (*syscall.NlMsghdr)(unsafe.Pointer(&doneMsg[0]))
	hdr.Len = uint32(len(doneMsg))
	hdr.Type = syscall.NLMSG_DONE
	payload = append(payload, doneMsg...)

	routes, done, err := parseIPv4DefaultRoutes(payload)
	if err != nil || !done {
		t.Fatalf("parseIPv4DefaultRoutes: done=%v err=%v", done, err)
	}
	want := []ipv4DefaultRoute{{oif: 5, metric: 200}, {oif: 6, metric: 100}}
	if !slices.Equal(routes, want) {
		t.Fatalf("routes=%+v, want %+v", routes, want)
	}
}
