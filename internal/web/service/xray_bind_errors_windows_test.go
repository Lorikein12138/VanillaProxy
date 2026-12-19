package service

import (
	"net"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestBindConflictWindowsErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		transparent bool
		want        string
	}{
		{"address in use", windows.WSAEADDRINUSE, false, "another process holds it"},
		{"address in use with transparent proxy", windows.WSAEADDRINUSE, true, "another process holds it"},
		{"address not available", windows.WSAEADDRNOTAVAIL, false, "this host has no such address"},
		{"address not available with transparent proxy", windows.WSAEADDRNOTAVAIL, true, ""},
		{"access denied", windows.WSAEACCES, false, "the panel may not bind it"},
		{"access denied with transparent proxy", windows.WSAEACCES, true, "the panel may not bind it"},
		{"other error", windows.WSAEINVAL, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := &net.OpError{Op: "listen", Net: "tcp", Err: &os.SyscallError{Syscall: "bind", Err: tc.err}}
			if got := bindErrorRefusal(err, tc.transparent); got != tc.want {
				t.Fatalf("refusal = %q, want %q", got, tc.want)
			}
		})
	}
}
