package tor

import "os"

// lockFile: a temporary directory of a killed engine is left behind on Windows.
func lockFile(file *os.File) error {
	return os.ErrInvalid
}
