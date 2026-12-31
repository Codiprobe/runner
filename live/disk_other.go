//go:build !linux && !darwin

package live

func diskFree(string) int64 { return -1 }
