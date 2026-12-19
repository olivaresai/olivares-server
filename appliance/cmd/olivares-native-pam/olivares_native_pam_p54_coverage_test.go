// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivaresai/olivares/core/nativepam"
)

func TestNativePAMConstantsContractP54(t *testing.T) {
	if nativepam.WorkerLifetime <= 0 {
		t.Fatalf("WorkerLifetime = %v, want > 0", nativepam.WorkerLifetime)
	}
	if nativepam.SocketPath != "/run/olivares-helpers/pam.sock" {
		t.Fatalf("SocketPath = %q, want /run/olivares-helpers/pam.sock", nativepam.SocketPath)
	}
	if nativepam.WorkerPath != "/usr/libexec/olivares/olivares-native-pam" {
		t.Fatalf("WorkerPath = %q, want /usr/libexec/olivares/olivares-native-pam", nativepam.WorkerPath)
	}
	if nativepam.AccountService != "sshd" {
		t.Fatalf("AccountService = %q, want sshd", nativepam.AccountService)
	}
	if nativepam.MaxLogin <= 0 || nativepam.MaxPassword <= 0 {
		t.Fatalf("invalid bounds: MaxLogin=%d MaxPassword=%d", nativepam.MaxLogin, nativepam.MaxPassword)
	}
}

func TestValidRequestBoundsAndControlCharsP54(t *testing.T) {
	if !nativepam.ValidRequest("alice", []byte("s3cret-pass")) {
		t.Fatal("ValidRequest rejected valid login and password")
	}

	invalid := []struct {
		name  string
		login string
		pass  []byte
	}{
		{"empty login", "", []byte("pass")},
		{"empty password", "alice", nil},
		{"login too long", strings.Repeat("a", nativepam.MaxLogin+1), []byte("pass")},
		{"password too long", "alice", []byte(strings.Repeat("p", nativepam.MaxPassword+1))},
		{"login NUL", "ali\x00ce", []byte("pass")},
		{"login LF", "alice\n", []byte("pass")},
		{"password CR", "alice", []byte("pa\rss")},
		{"password LF", "alice", []byte("pa\nss")},
		{"password NUL", "alice", []byte("pa\x00ss")},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if nativepam.ValidRequest(tc.login, tc.pass) {
				t.Fatalf("ValidRequest(%q, %q) = true, want false", tc.login, string(tc.pass))
			}
		})
	}
}

func TestServeWorkerWithClosedUnixPairP54(t *testing.T) {
	dir, err := os.MkdirTemp("", "pam-p54-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sockPath := filepath.Join(dir, "s.sock")
	addr := &net.UnixAddr{Name: sockPath, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan *net.UnixConn, 1)
	go func() {
		conn, acceptErr := ln.AcceptUnix()
		if acceptErr == nil {
			accepted <- conn
		} else {
			accepted <- nil
		}
	}()

	client, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	_ = client.Close()

	server := <-accepted
	if server == nil {
		t.Fatal("AcceptUnix returned nil")
	}
	defer func() { _ = server.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := nativepam.ServeWorker(ctx, server, cancel); err == nil {
		t.Fatal("ServeWorker on closed peer returned nil, want refusal/error")
	}
}

func TestFileConnRejectsNonSocketPipeP54(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = r.Close()
		_ = w.Close()
	}()

	conn, err := net.FileConn(r)
	if err == nil {
		_ = conn.Close()
		t.Fatal("net.FileConn on pipe succeeded, want error")
	}
}

func TestLocalAccountRefusesUnknownUserP54(t *testing.T) {
	for _, login := range []string{"", "olivares_nonexistent_user_p54_99999"} {
		if _, err := nativepam.LocalAccount(login); !errors.Is(err, nativepam.ErrRefused) {
			t.Fatalf("LocalAccount(%q) error = %v, want %v", login, err, nativepam.ErrRefused)
		}
	}
}
