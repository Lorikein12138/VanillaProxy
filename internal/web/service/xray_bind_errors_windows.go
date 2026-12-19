package service

import "golang.org/x/sys/windows"

// Windows socket operations return Winsock codes, rather than the POSIX
// compatibility errors exposed by syscall.
const (
	bindAddressInUse        = windows.WSAEADDRINUSE
	bindAddressNotAvailable = windows.WSAEADDRNOTAVAIL
	bindAccessDenied        = windows.WSAEACCES
)
