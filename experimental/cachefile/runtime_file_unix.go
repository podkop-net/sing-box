//go:build unix

package cachefile

import (
	"os"
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

// privateDirectory makes the directory of the runtime path, which only this user can open,
// and checks that it is one: a directory, not a link, of this user, with no access for
// others. A temporary directory that all users can write may hold one of the same name made
// by another user, as tmux checks the directory of its sockets.
func privateDirectory(path string) error {
	err := os.Mkdir(path, 0o700)
	if err != nil && !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, isStat := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !isStat || int(stat.Uid) != os.Geteuid() || info.Mode().Perm()&0o077 != 0 {
		return E.New("not a directory of this user only: ", path)
	}
	return nil
}

// sameFilesystem tells whether the directories a and b are on one filesystem (one device);
// false when either cannot be read.
func sameFilesystem(a string, b string) bool {
	var statA, statB syscall.Stat_t
	return syscall.Stat(a, &statA) == nil && syscall.Stat(b, &statB) == nil && statA.Dev == statB.Dev
}
