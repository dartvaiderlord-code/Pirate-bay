//go:build !windows

package app

// Android supplies the app-private, no-backup directory.
func protect(data []byte) ([]byte, error)   { return data, nil }
func unprotect(data []byte) ([]byte, error) { return data, nil }
