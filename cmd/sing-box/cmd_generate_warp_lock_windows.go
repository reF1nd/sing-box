//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

func ignoreWARPSIGPIPE() {}

func validateWARPAccountPath(path string) error {
	// Reject trailing spaces or periods in path components on Windows because Win32
	// path normalization strips them from the account path while leaving sibling
	// .lock/.pending filenames distinct, which would allow lock bypasses.
	for _, seg := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		last := seg[len(seg)-1]
		if last == ' ' || last == '.' {
			return E.New("account file path must not contain components ending with spaces or periods on Windows")
		}
	}
	return nil
}

func windowsLongPath(path string) (string, error) {
	inUTF16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 260)
	for {
		n, err := windows.GetLongPathName(inUTF16, &buf[0], uint32(len(buf)))
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", E.New("resolve Windows long path")
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
}

func canonicalizeWARPAccountPath(path string) (string, error) {
	// Resolve 8.3 short-name aliases to a single canonical long path without following
	// symlinks, so short and long aliases derive the same .lock and .pending files.
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return path, nil
		}
		if longPath, longErr := windowsLongPath(path); longErr == nil {
			return longPath, nil
		}
		return path, nil
	} else if !os.IsNotExist(err) {
		return path, nil
	}
	parent := filepath.Dir(path)
	if pInfo, err := os.Lstat(parent); err == nil && pInfo.Mode()&os.ModeSymlink == 0 {
		if longParent, longErr := windowsLongPath(parent); longErr == nil {
			return filepath.Join(longParent, filepath.Base(path)), nil
		}
	}
	return path, nil
}

func currentWindowsUserSID() (*windows.SID, error) {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || tokenUser == nil || tokenUser.User.Sid == nil {
		return nil, E.New("query current Windows user SID")
	}
	return tokenUser.User.Sid, nil
}

func ownerOnlyWindowsSecurityAttributes() (*windows.SecurityAttributes, error) {
	userSID, err := currentWindowsUserSID()
	if err != nil {
		return nil, err
	}
	userSIDStr := userSID.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + userSIDStr + "D:P(A;;FA;;;" + userSIDStr + ")")
	if err != nil {
		return nil, E.New("build owner-only Windows security descriptor")
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, nil
}

func acquireWARPAccountLock(lockPath string) (*os.File, error) {
	if info, err := os.Lstat(lockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, E.New("account lock path must be a regular file")
		}
	} else if !os.IsNotExist(err) {
		return nil, E.New("check account lock path")
	}
	sa, err := ownerOnlyWindowsSecurityAttributes()
	if err != nil {
		return nil, err
	}
	pathUTF16, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, E.New("invalid account lock path")
	}
	handle, err := windows.CreateFile(
		pathUTF16,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		sa,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, E.New("open account lock file")
	}
	file := os.NewFile(uintptr(handle), lockPath)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, E.New("account lock path must be a regular file")
	}
	err = windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if err != nil {
		file.Close()
		return nil, E.New("account file is currently locked by another process")
	}
	return file, nil
}

func releaseWARPAccountLock(file *os.File) {
	if file == nil {
		return
	}
	_ = windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &windows.Overlapped{})
	_ = file.Close()
}

func createWARPTempFile(dir string) (*os.File, error) {
	sa, err := ownerOnlyWindowsSecurityAttributes()
	if err != nil {
		return nil, err
	}
	for range 16 {
		var suffix [8]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return nil, E.New("generate temporary account filename")
		}
		tmpPath := filepath.Join(dir, ".warp-account-"+hex.EncodeToString(suffix[:])+".tmp")
		pathUTF16, err := windows.UTF16PtrFromString(tmpPath)
		if err != nil {
			return nil, E.New("invalid temporary account path")
		}
		handle, err := windows.CreateFile(
			pathUTF16,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			sa,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if err != nil {
			if err == windows.ERROR_FILE_EXISTS {
				continue
			}
			return nil, E.New("create temporary account file")
		}
		file := os.NewFile(uintptr(handle), tmpPath)
		// Verify the filesystem actually persisted the owner and protected owner-only DACL
		// before writing any credentials (e.g., reject FAT/exFAT volumes without ACL support).
		if permErr := checkWARPAccountFilePermissions(file, nil); permErr != nil {
			_ = file.Close()
			_ = os.Remove(tmpPath)
			return nil, E.Cause(permErr, "verify Windows ACL on newly created account file")
		}
		return file, nil
	}
	return nil, E.New("create temporary account file")
}

func checkWARPAccountFilePermissions(file *os.File, _ os.FileInfo) error {
	if file == nil {
		return nil
	}
	token := windows.GetCurrentProcessToken()
	userSID, err := currentWindowsUserSID()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(
		windows.Handle(file.Fd()),
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		return E.New("inspect Windows account file ACL")
	}
	ownerSID, _, err := sd.Owner()
	if err != nil || ownerSID == nil {
		return E.New("inspect Windows account file owner")
	}
	ownerOK := userSID.Equals(ownerSID) || (token.IsElevated() && ownerSID.IsWellKnown(windows.WinBuiltinAdministratorsSid))
	if !ownerOK {
		return E.New("account file is not owned by the current Windows user")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return E.New("account file has an empty or missing Windows DACL; restrict file permissions to the current user")
	}
	sddl := sd.String()
	daclIdx := strings.Index(sddl, "D:")
	if daclIdx == -1 {
		return E.New("account file has no Windows DACL; restrict file permissions to the current user")
	}
	daclSection := sddl[daclIdx+2:]
	if saclIdx := strings.Index(daclSection, "S:"); saclIdx != -1 {
		daclSection = daclSection[:saclIdx]
	}
	firstACE := strings.IndexByte(daclSection, '(')
	if firstACE == -1 {
		return E.New("account file has no Windows DACL entries; restrict file permissions to the current user")
	}
	flags := daclSection[:firstACE]
	if !strings.Contains(flags, "P") {
		return E.New("account file inherits Windows ACLs; disable inheritance and restrict permissions to the current user")
	}
	aces := daclSection[firstACE:]
	for len(aces) > 0 {
		if aces[0] != '(' {
			return E.New("unexpected Windows DACL format on account file")
		}
		end := strings.IndexByte(aces, ')')
		if end == -1 {
			return E.New("unexpected Windows DACL format on account file")
		}
		parts := strings.Split(aces[1:end], ";")
		if len(parts) < 6 {
			return E.New("unexpected Windows DACL entry on account file")
		}
		aceType, trustee := parts[0], parts[5]
		if aceType == "A" || aceType == "OA" || aceType == "XA" || aceType == "ZA" {
			switch trustee {
			case "OW", "SY", "BA":
			default:
				trusteeSID, sidErr := windows.StringToSid(trustee)
				if sidErr != nil || !userSID.Equals(trusteeSID) {
					return E.New("account file permissions are too permissive; restrict Windows ACL to the current user")
				}
			}
		}
		aces = aces[end+1:]
	}
	return nil
}

func publishWARPAccountFileCreateOnly(tmpPath string, targetPath string, renameFn func(string, string) error, _ func(string) error) (string, error) {
	if renameFn != nil {
		if _, err := os.Lstat(targetPath); err == nil {
			return "", os.ErrExist
		} else if !os.IsNotExist(err) {
			return "", err
		}
		return "", renameFn(tmpPath, targetPath)
	}
	fromUTF16, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return "", err
	}
	toUTF16, err := windows.UTF16PtrFromString(targetPath)
	if err != nil {
		return "", err
	}
	// MoveFileEx without MOVEFILE_REPLACE_EXISTING fails atomically if targetPath already exists.
	return "", windows.MoveFileEx(fromUTF16, toUTF16, 0)
}

func removeVerifiedWARPAccountFile(path string, expectedInfo os.FileInfo, expectedDeviceID string, expectedToken string, removeFn func(string) error) (bool, string, error) {
	if removeFn != nil {
		curAcc, curInfo, reloadErr := loadWARPAccountFile(path)
		if reloadErr != nil || !os.SameFile(expectedInfo, curInfo) || curAcc.DeviceID != expectedDeviceID || (expectedToken != "" && curAcc.Token != expectedToken) {
			return true, "", nil
		}
		return false, "", removeFn(path)
	}
	// Open exclusively with DELETE access and verify handle identity, ACL, and credentials
	// before marking delete-on-close on the exact verified handle.
	pathUTF16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, "", E.New("invalid account file path")
	}
	handle, err := windows.CreateFile(
		pathUTF16,
		windows.GENERIC_READ|windows.DELETE,
		0,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
			return true, "", nil
		}
		return false, "", err
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()

	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || !os.SameFile(expectedInfo, info) {
		return true, "", nil
	}
	if err := checkWARPAccountFilePermissions(file, info); err != nil {
		return true, "", nil
	}
	data, err := io.ReadAll(io.LimitReader(file, warpMaxAccountFileSize+1))
	if err != nil || len(data) > warpMaxAccountFileSize {
		return true, "", nil
	}
	acc, err := decodeStrictWARPAccountFile(data)
	if err != nil || acc.DeviceID != expectedDeviceID || (expectedToken != "" && acc.Token != expectedToken) {
		return true, "", nil
	}
	var deleteFile byte = 1
	if err := windows.SetFileInformationByHandle(windows.Handle(file.Fd()), windows.FileDispositionInfo, &deleteFile, 1); err != nil {
		return false, "", err
	}
	return false, "", nil
}

func syncWARPDir(string) (bool, error) {
	return false, nil
}
