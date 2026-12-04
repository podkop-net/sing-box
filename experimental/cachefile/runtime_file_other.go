//go:build !unix

package cachefile

import E "github.com/sagernet/sing/common/exceptions"

// privateDirectory: the cache does not move where the owner of a directory is not checked
// this way (runtime_file_unix.go).
func privateDirectory(path string) error {
	return E.New("the cache file does not move on this system")
}

// sameFilesystem: not told on this system, where the cache does not move.
func sameFilesystem(string, string) bool {
	return false
}
