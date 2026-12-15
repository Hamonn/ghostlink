package ipc

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
)

const (
	socketDirPerm  = 0o700
	socketFilePerm = 0o600
	lockFileName   = "ghostlink.lock"
	// maxSocketPath is the portable sun_path limit (104 on macOS/BSD, 108 on
	// Linux, both including the terminating NUL).
	maxSocketPath = 103
)

// ErrSocketPathTooLong reports a socket path the OS cannot bind.
var ErrSocketPathTooLong = errors.New("ipc: socket path too long")

// Listen creates the daemon socket at path. The parent directory is created
// (or tightened) to 0700 so no other user can connect.
//
// A lock file next to the socket is held for the listener's lifetime, so a
// second daemon fails with ErrAlreadyRunning however busy the first one is,
// and any socket found while holding the lock is a crashed daemon's leftover
// that can be removed safely.
func Listen(path string) (net.Listener, error) {
	if len(path) > maxSocketPath {
		return nil, fmt.Errorf("%w: %d bytes > %d (%s); use a shorter $XDG_RUNTIME_DIR or $GHOSTLINK_HOME",
			ErrSocketPathTooLong, len(path), maxSocketPath, path)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, socketDirPerm); err != nil {
		return nil, fmt.Errorf("ipc: create socket dir: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, socketDirPerm); err != nil { // #nosec G302 -- a directory: 0700 is owner-only
			return nil, fmt.Errorf("ipc: restrict socket dir: %w", err)
		}
	}
	lock, err := acquireLock(filepath.Join(dir, lockFileName))
	if err != nil {
		return nil, err
	}
	if err := removeStale(path); err != nil {
		_ = lock.Close()
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("ipc: listen %s: %w", path, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, socketFilePerm); err != nil {
			_ = ln.Close()
			_ = lock.Close()
			return nil, fmt.Errorf("ipc: restrict socket: %w", err)
		}
	}
	return &lockedListener{Listener: ln, lock: lock}, nil
}

func acquireLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, socketFilePerm) // #nosec G304 -- our own lock file path from config
	if err != nil {
		return nil, fmt.Errorf("ipc: open lock file: %w", err)
	}
	ok, err := tryLock(f)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("ipc: lock %s: %w", path, err)
	}
	if !ok {
		_ = f.Close()
		return nil, fmt.Errorf("%w (lock %s is held)", ErrAlreadyRunning, path)
	}
	return f, nil
}

// removeStale deletes a leftover socket. Only call it while holding the lock.
func removeStale(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("ipc: stat socket: %w", err)
	}
	if fi.IsDir() {
		return fmt.Errorf("ipc: socket path %s is a directory", path)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("ipc: remove stale socket: %w", err)
	}
	return nil
}

// lockedListener releases the daemon lock after the socket is closed.
type lockedListener struct {
	net.Listener
	lock *os.File
}

func (l *lockedListener) Close() error {
	err := l.Listener.Close()
	if lerr := l.lock.Close(); err == nil && !errors.Is(lerr, os.ErrClosed) {
		err = lerr
	}
	return err
}
