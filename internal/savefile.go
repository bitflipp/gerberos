package gerberos

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// checkSaveFile makes sure the file to be restored is a regular file, owned
// by the current user and not writable by anybody else, because its content
// is handed to ipset/nft with elevated privileges.
func checkSaveFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf(`"%s" is not a regular file`, path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf(`"%s" is writable by group or others`, path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf(`"%s" is not owned by the current user`, path)
	}
	return nil
}

// writeSaveFile atomically replaces path with the data produced by write. The
// file is created with mode 0600 in the same directory and renamed into
// place, which also prevents following a symlink planted at path.
func writeSaveFile(path string, write func(w io.Writer) error) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if err = write(f); err != nil {
		return err
	}
	// Always ensure file is saved to disk. This should prevent loss of banned IPs on shutdown.
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
