//go:build !windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

func ignoreWARPSIGPIPE() {
	signal.Ignore(syscall.SIGPIPE)
}

func validateWARPAccountPath(string) error {
	return nil
}

func canonicalizeWARPAccountPath(path string) (string, error) {
	return path, nil
}

func acquireWARPAccountLock(lockPath string) (*os.File, error) {
	if info, err := os.Lstat(lockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, E.New("account lock path must be a regular file")
		}
	} else if !os.IsNotExist(err) {
		return nil, E.New("check account lock path")
	}
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, E.New("open account lock file")
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, E.New("account lock path must be a regular file")
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, E.New("account file is currently locked by another process")
	}
	return file, nil
}

func releaseWARPAccountLock(file *os.File) {
	if file == nil {
		return
	}
	_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	_ = file.Close()
}

func createWARPTempFile(dir string) (*os.File, error) {
	tmpFile, err := os.CreateTemp(dir, ".warp-account-*.tmp")
	if err != nil {
		return nil, E.New("create temporary account file")
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		name := tmpFile.Name()
		_ = tmpFile.Close()
		_ = os.Remove(name)
		return nil, E.New("set account file permissions")
	}
	return tmpFile, nil
}

func checkWARPAccountFilePermissions(_ *os.File, info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return E.New("account file permissions are too permissive (run chmod 600 on the account file)")
	}
	return nil
}

func publishWARPAccountFileCreateOnly(tmpPath string, targetPath string, renameFn func(string, string) error, removeFn func(string) error) (string, error) {
	if renameFn != nil {
		if _, err := os.Lstat(targetPath); err == nil {
			return "", os.ErrExist
		} else if !os.IsNotExist(err) {
			return "", err
		}
		return "", renameFn(tmpPath, targetPath)
	}
	if err := os.Link(tmpPath, targetPath); err != nil {
		return "", err
	}
	if removeFn == nil {
		removeFn = os.Remove
	}
	if err := removeFn(tmpPath); err != nil && !os.IsNotExist(err) {
		return tmpPath, nil
	}
	return "", nil
}

func removeVerifiedWARPAccountFile(path string, expectedInfo os.FileInfo, expectedDeviceID string, expectedToken string, removeFn func(string) error) (bool, string, error) {
	curAcc, curInfo, reloadErr := loadWARPAccountFile(path)
	if reloadErr != nil || !os.SameFile(expectedInfo, curInfo) || curAcc.DeviceID != expectedDeviceID || (expectedToken != "" && curAcc.Token != expectedToken) {
		return true, "", nil
	}
	if removeFn != nil {
		return false, "", removeFn(path)
	}
	// Atomically move the target to a private sibling path and re-verify before unlinking,
	// so a concurrent replacement between load and unlink can never delete a different file.
	dir := filepath.Dir(path)
	var stagePath string
	for range 16 {
		var suffix [8]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return false, "", E.New("generate staging filename for account removal")
		}
		candidate := filepath.Join(dir, ".warp-del-"+hex.EncodeToString(suffix[:])+".tmp")
		if _, err := os.Lstat(candidate); os.IsNotExist(err) {
			stagePath = candidate
			break
		}
	}
	if stagePath == "" {
		return false, "", E.New("allocate staging filename for account removal")
	}
	if err := os.Rename(path, stagePath); err != nil {
		if os.IsNotExist(err) {
			return true, "", nil
		}
		return false, "", err
	}
	stagedAcc, stagedInfo, stageErr := loadWARPAccountFile(stagePath)
	if stageErr != nil || !os.SameFile(expectedInfo, stagedInfo) || stagedAcc.DeviceID != expectedDeviceID || (expectedToken != "" && stagedAcc.Token != expectedToken) {
		// Restore the unrelated entry without clobbering any newer entry at path.
		if linfo, lerr := os.Lstat(stagePath); lerr == nil && linfo.IsDir() {
			if _, dstErr := os.Lstat(path); os.IsNotExist(dstErr) {
				if os.Rename(stagePath, path) == nil {
					return true, "", nil
				}
			}
			return true, stagePath, nil
		}
		if linkErr := os.Link(stagePath, path); linkErr == nil {
			_ = os.Remove(stagePath)
			return true, "", nil
		}
		return true, stagePath, nil
	}
	return false, "", os.Remove(stagePath)
}

func syncWARPDir(dirPath string) (bool, error) {
	dir, err := os.Open(dirPath)
	if err != nil {
		return false, err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		if errIsUnsupportedSync(syncErr) {
			return false, closeErr
		}
		return false, syncErr
	}
	if closeErr != nil {
		return false, closeErr
	}
	return true, nil
}

func errIsUnsupportedSync(err error) bool {
	return errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.EROFS) ||
		errors.Is(err, syscall.EBADF)
}
