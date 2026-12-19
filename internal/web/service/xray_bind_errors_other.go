//go:build !windows

package service

import "syscall"

const (
	bindAddressInUse        = syscall.EADDRINUSE
	bindAddressNotAvailable = syscall.EADDRNOTAVAIL
	bindAccessDenied        = syscall.EACCES
)
