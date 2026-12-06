package gerberos

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// checkSaveFileInfo makes sure the given file info describes a regular file
// with a single hard link, owned by the current user and not writable by
// anybody else, because the file content is handed to ipset/nft with elevated
// privileges.
func checkSaveFileInfo(path string, fi os.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf(`"%s" is not a regular file`, path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf(`"%s" is writable by group or others`, path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Geteuid() {
			return fmt.Errorf(`"%s" is not owned by the current user`, path)
		}
		if st.Nlink != 1 {
			return fmt.Errorf(`"%s" has multiple hard links`, path)
		}
	}
	return nil
}

// checkSaveFileDir makes sure the directory containing the save file is owned
// by the current user and not writable by anybody else, so that the save file
// cannot be planted or replaced by others.
func checkSaveFileDir(path string) error {
	dir := filepath.Dir(path)
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf(`"%s" is not a directory`, dir)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf(`directory "%s" is writable by group or others`, dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf(`directory "%s" is not owned by the current user`, dir)
	}
	return nil
}

// checkSaveFile makes sure the file to be restored passes checkSaveFileInfo.
func checkSaveFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return checkSaveFileInfo(path, fi)
}

// openSaveFile opens the save file for reading without following a symlink
// planted at path and verifies the opened file itself, so that the checks
// cannot be bypassed by replacing the file after they were performed.
func openSaveFile(path string) (*os.File, error) {
	if err := checkSaveFileDir(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if err := checkSaveFileInfo(path, fi); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// writeSaveFile atomically replaces path with the data produced by write. The
// file is created with mode 0600 in the same directory and renamed into
// place, which also prevents following a symlink planted at path.
func writeSaveFile(path string, write func(w io.Writer) error) (err error) {
	dir := filepath.Dir(path)
	if err := checkSaveFileDir(path); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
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
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	// Ensure the rename itself is durable, too.
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
