package tor

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

// dataDirectory is where tor keeps its state.
//
// The one of the option data_directory is made when it is not there, with an empty torrc, and
// is never removed. Without the option it is a directory of the temporary directory. That one
// is kept between the starts of tor, which would fetch the whole view of its network again, and
// removed at the close of the outbound. An engine that was killed leaves it behind, megabytes
// that a router has in memory: the next one that needs such a directory removes those that
// no process owns.
type dataDirectory struct {
	ctx context.Context
	// path of the directory, and of the torrc in it; path is empty until a temporary one is
	// made
	path  string
	torrc string
	// geoIP are the files of the directory that tor is told of, by the option that does
	geoIP map[string]string
	// owner is locked for as long as a temporary directory is ours
	temporary bool
	owner     *os.File
}

const (
	temporaryPrefix = "sing-box-tor-"
	// ownerFile is locked by the engine a temporary directory belongs to: a lock ends with
	// the process that holds it
	ownerFile = "sing-box-owner"
)

func (d *dataDirectory) prepare() error {
	if d.path == "" || d.temporary {
		err := d.prepareTemporary()
		if err != nil {
			return err
		}
	} else {
		path, err := filepath.Abs(d.path)
		if err != nil {
			return err
		}
		d.path = path
		err = filemanager.MkdirAll(d.ctx, d.path, 0o755)
		if err != nil {
			return err
		}
	}
	d.torrc = filepath.Join(d.path, "torrc")
	info, err := filemanager.Stat(d.ctx, d.torrc)
	if os.IsNotExist(err) {
		err = filemanager.WriteFile(d.ctx, d.torrc, []byte(""), 0o600)
	} else if err == nil && info.IsDir() {
		err = E.New("Tor configuration path is a directory: ", d.torrc)
	}
	if err != nil {
		return err
	}
	d.geoIP = make(map[string]string)
	for option, name := range map[string]string{"--GeoIPFile": "geoip", "--GeoIPv6File": "geoip6"} {
		path := filepath.Join(d.path, name)
		info, err = filemanager.Stat(d.ctx, path)
		if err == nil && !info.IsDir() {
			d.geoIP[option] = path
		}
	}
	return nil
}

func (d *dataDirectory) prepareTemporary() error {
	if d.path != "" {
		_, err := os.Stat(d.path)
		if err == nil {
			return nil
		}
		// something cleaned the temporary directory
		d.close()
	}
	base, err := filepath.Abs(filemanager.TempPath(d.ctx))
	if err != nil {
		return err
	}
	removeAbandoned(base)
	d.path, err = os.MkdirTemp(base, temporaryPrefix)
	if err != nil {
		return err
	}
	d.temporary = true
	// without an owner it is not removed by others: tor works as well
	d.owner, _ = own(d.path)
	return nil
}

// own makes the owner file of a directory. It has its name only once it is locked: one that
// can be locked belongs to nobody.
func own(directory string) (*os.File, error) {
	path := filepath.Join(directory, ownerFile)
	owner, err := os.OpenFile(path+".new", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	err = lockFile(owner)
	if err == nil {
		err = os.Rename(path+".new", path)
	}
	if err != nil {
		owner.Close()
		os.Remove(path + ".new")
		return nil, err
	}
	return owner, nil
}

// removeAbandoned removes the temporary directories whose engine is gone.
func removeAbandoned(base string) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), temporaryPrefix) {
			continue
		}
		path := filepath.Join(base, entry.Name())
		owner, err := os.OpenFile(filepath.Join(path, ownerFile), os.O_RDWR, 0)
		if err != nil {
			continue
		}
		if lockFile(owner) == nil {
			os.RemoveAll(path)
		}
		owner.Close()
	}
}

// close removes a temporary directory.
func (d *dataDirectory) close() {
	if !d.temporary {
		return
	}
	os.RemoveAll(d.path)
	if d.owner != nil {
		d.owner.Close()
		d.owner = nil
	}
	d.path = ""
	d.temporary = false
}
