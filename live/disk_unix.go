//go:build linux || darwin

package live

import "syscall"

// diskFree is the room left where dir is, in bytes, or -1 when unknown.
func diskFree(dir string) int64 {
	var s syscall.Statfs_t
	if syscall.Statfs(dir, &s) != nil {
		return -1
	}
	return int64(min(s.Bavail, 1<<40)) * int64(s.Bsize)
}
