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
	"testing"
	"time"

	"github.com/olivaresai/olivares/core/nativepam"
)

func shortSocketDir(t *testing.T) string {
	t.Helper()
	if dir, err := os.MkdirTemp("/tmp", "olvpam-*"); err == nil {
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		return dir
	}
	return t.TempDir()
}

func unixPair(t *testing.T) (*os.File, *net.UnixConn) {
	t.Helper()
	sockPath := filepath.Join(shortSocketDir(t), "p.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %q: %v", sockPath, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	client, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial unix %q: %v", sockPath, err)
	}
	t.Cleanup(func() { _ = client.Close() })

	var server net.Conn
	select {
	case err := <-acceptErr:
		t.Fatalf("accept unix: %v", err)
	case server = <-accepted:
	}
	defer server.Close()

	unixServer, ok := server.(*net.UnixConn)
	if !ok {
		t.Fatalf("accepted conn type = %T, want *net.UnixConn", server)
	}
	file, err := unixServer.File()
	if err != nil {
		t.Fatalf("unixServer.File(): %v", err)
	}
	return file, client.(*net.UnixConn)
}

func TestRunPrivilegeAndArgumentBoundaries(t *testing.T) {
	tests := []struct {
		name string
		args []string
		euid int
	}{
		{name: "non-root euid 1000", args: []string{"olivares-native-pam"}, euid: 1000},
		{name: "non-root euid nobody", args: []string{"olivares-native-pam"}, euid: 65534},
		{name: "empty args", args: nil, euid: 0},
		{name: "help flag refused", args: []string{"olivares-native-pam", "--help"}, euid: 0},
		{name: "extra argument refused", args: []string{"olivares-native-pam", "sshd"}, euid: 0},
		{name: "path traversal argument refused", args: []string{"olivares-native-pam", "../etc/shadow"}, euid: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fileCalled := false
			serveCalled := false
			code := run(context.Background(), workerConfig{
				args:    tc.args,
				geteuid: func() int { return tc.euid },
				file: func() *os.File {
					fileCalled = true
					return nil
				},
				lifetime: time.Second,
				serve: func(context.Context, *net.UnixConn, context.CancelFunc) error {
					serveCalled = true
					return nil
				},
			})
			if code != 1 {
				t.Fatalf("run() = %d, want 1", code)
			}
			if fileCalled || serveCalled {
				t.Fatalf("fileCalled=%t serveCalled=%t, want both false", fileCalled, serveCalled)
			}
		})
	}
}

func TestRunDescriptorBoundaries(t *testing.T) {
	t.Run("nil file descriptor returns 1", func(t *testing.T) {
		serveCalled := false
		code := run(context.Background(), workerConfig{
			args:     []string{"olivares-native-pam"},
			geteuid:  func() int { return 0 },
			file:     func() *os.File { return nil },
			lifetime: time.Second,
			serve: func(context.Context, *net.UnixConn, context.CancelFunc) error {
				serveCalled = true
				return nil
			},
		})
		if code != 1 || serveCalled {
			t.Fatalf("code=%d serveCalled=%t, want 1/false", code, serveCalled)
		}
	})

	t.Run("regular file is rejected as non-socket", func(t *testing.T) {
		f, err := os.Create(filepath.Join(t.TempDir(), "not-a-socket"))
		if err != nil {
			t.Fatal(err)
		}
		serveCalled := false
		code := run(context.Background(), workerConfig{
			args:     []string{"olivares-native-pam"},
			geteuid:  func() int { return 0 },
			file:     func() *os.File { return f },
			lifetime: time.Second,
			serve: func(context.Context, *net.UnixConn, context.CancelFunc) error {
				serveCalled = true
				return nil
			},
		})
		if code != 1 || serveCalled {
			t.Fatalf("code=%d serveCalled=%t, want 1/false", code, serveCalled)
		}
	})

	t.Run("pipe descriptor is rejected as non-socket", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		serveCalled := false
		code := run(context.Background(), workerConfig{
			args:     []string{"olivares-native-pam"},
			geteuid:  func() int { return 0 },
			file:     func() *os.File { return r },
			lifetime: time.Second,
			serve: func(context.Context, *net.UnixConn, context.CancelFunc) error {
				serveCalled = true
				return nil
			},
		})
		if code != 1 || serveCalled {
			t.Fatalf("code=%d serveCalled=%t, want 1/false", code, serveCalled)
		}
	})

	t.Run("tcp socket is rejected as non-unix connection", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		accepted := make(chan net.Conn, 1)
		go func() {
			if c, err := ln.Accept(); err == nil {
				accepted <- c
			}
		}()
		client, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server := <-accepted
		defer server.Close()
		f, err := server.(*net.TCPConn).File()
		if err != nil {
			t.Fatal(err)
		}
		serveCalled := false
		code := run(context.Background(), workerConfig{
			args:     []string{"olivares-native-pam"},
			geteuid:  func() int { return 0 },
			file:     func() *os.File { return f },
			lifetime: time.Second,
			serve: func(context.Context, *net.UnixConn, context.CancelFunc) error {
				serveCalled = true
				return nil
			},
		})
		if code != 1 || serveCalled {
			t.Fatalf("code=%d serveCalled=%t, want 1/false", code, serveCalled)
		}
	})
}

func TestRunUnixSocketHappyPathAndErrors(t *testing.T) {
	t.Run("serves accepted unix socket with bounded deadline and returns 0", func(t *testing.T) {
		file, _ := unixPair(t)
		var hasDeadline bool
		var gotConn *net.UnixConn
		code := run(context.Background(), workerConfig{
			args:     []string{"olivares-native-pam"},
			geteuid:  func() int { return 0 },
			file:     func() *os.File { return file },
			lifetime: 2 * time.Second,
			serve: func(ctx context.Context, c *net.UnixConn, cancel context.CancelFunc) error {
				_, hasDeadline = ctx.Deadline()
				gotConn = c
				if cancel == nil {
					return errors.New("missing cancel func")
				}
				return c.Close()
			},
		})
		if code != 0 {
			t.Fatalf("run() = %d, want 0", code)
		}
		if gotConn == nil || !hasDeadline {
			t.Fatalf("gotConn=%v hasDeadline=%t, want non-nil/true", gotConn, hasDeadline)
		}
	})

	t.Run("serve error returns 1", func(t *testing.T) {
		file, _ := unixPair(t)
		code := run(context.Background(), workerConfig{
			args:     []string{"olivares-native-pam"},
			geteuid:  func() int { return 0 },
			file:     func() *os.File { return file },
			lifetime: time.Second,
			serve: func(_ context.Context, c *net.UnixConn, _ context.CancelFunc) error {
				_ = c.Close()
				return nativepam.ErrRefused
			},
		})
		if code != 1 {
			t.Fatalf("run() = %d, want 1", code)
		}
	})

	t.Run("real nativepam.ServeWorker refuses malformed peer connection", func(t *testing.T) {
		file, client := unixPair(t)
		_, _ = client.Write([]byte("BAD!"))
		_ = client.Close()
		code := run(context.Background(), workerConfig{
			args:     []string{"olivares-native-pam"},
			geteuid:  func() int { return 0 },
			file:     func() *os.File { return file },
			lifetime: 2 * time.Second,
			serve:    nativepam.ServeWorker,
		})
		if code != 1 {
			t.Fatalf("run(ServeWorker) = %d, want 1", code)
		}
	})
}

func TestRunCancellationClosesBlockedSocket(t *testing.T) {
	t.Run("lifetime timeout exits 1 and closes connection", func(t *testing.T) {
		file, client := unixPair(t)
		unblock := make(chan struct{})
		defer close(unblock)

		code := run(context.Background(), workerConfig{
			args:     []string{"olivares-native-pam"},
			geteuid:  func() int { return 0 },
			file:     func() *os.File { return file },
			lifetime: 30 * time.Millisecond,
			serve: func(context.Context, *net.UnixConn, context.CancelFunc) error {
				<-unblock
				return nil
			},
		})
		if code != 1 {
			t.Fatalf("run() = %d, want 1 on timeout", code)
		}
		_ = client.SetReadDeadline(time.Now().Add(time.Second))
		var buf [1]byte
		if n, err := client.Read(buf[:]); err == nil || n != 0 {
			t.Fatalf("peer read after timeout = (%d, %v), want closed socket error", n, err)
		}
	})

	t.Run("parent context cancel exits 1 and closes connection", func(t *testing.T) {
		file, client := unixPair(t)
		ctx, cancel := context.WithCancel(context.Background())
		started := make(chan struct{})
		unblock := make(chan struct{})
		defer close(unblock)

		go func() {
			<-started
			cancel()
		}()

		code := run(ctx, workerConfig{
			args:     []string{"olivares-native-pam"},
			geteuid:  func() int { return 0 },
			file:     func() *os.File { return file },
			lifetime: 5 * time.Second,
			serve: func(context.Context, *net.UnixConn, context.CancelFunc) error {
				close(started)
				<-unblock
				return nil
			},
		})
		if code != 1 {
			t.Fatalf("run() = %d, want 1 on cancel", code)
		}
		_ = client.SetReadDeadline(time.Now().Add(time.Second))
		var buf [1]byte
		if n, err := client.Read(buf[:]); err == nil || n != 0 {
			t.Fatalf("peer read after cancel = (%d, %v), want closed socket error", n, err)
		}
	})
}
