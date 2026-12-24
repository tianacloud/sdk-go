//go:build !windows

package tiana

import "syscall"

const connectionRefused = syscall.ECONNREFUSED
