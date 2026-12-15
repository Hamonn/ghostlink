// Package daemon is the long-running GhostLink node. It starts locked (no
// identity in memory); after `unlock` it owns storage, the QUIC transport and
// mDNS discovery, and serves CLI/TUI clients over the ipc socket.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"

	"github.com/hamonn/ghostlink/internal/clipboard"
	"github.com/hamonn/ghostlink/internal/config"
	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/ipc"
	"github.com/hamonn/ghostlink/internal/storage"
)

// Addr is a host address (alias kept short for Options.LocalAddrs).
type Addr = netip.Addr

// Options configures a Daemon.
type Options struct {
	Paths  config.Paths
	Config config.Config
	Logger *slog.Logger
	// LocalAddrs lists this host's addresses for invites; nil enumerates the
	// network interfaces.
	LocalAddrs func() ([]Addr, error)
	// Clipboard opens the clipboard backend; nil detects the platform's.
	Clipboard func() (clipboard.Backend, error)
}

// Daemon serves the ipc API. It implements ipc.Handler and ipc.EventSource.
type Daemon struct {
	opts Options
	log  *slog.Logger
	hub  *hub

	unlockMu sync.Mutex // serialises Unlock; never held with mu across slow work
	mu       sync.Mutex // guards node and stopped
	node     *node
	stopped  bool
}

// New validates opts. Nothing is started until Run or Unlock.
func New(opts Options) (*Daemon, error) {
	if err := opts.Config.Validate(); err != nil {
		return nil, err
	}
	if opts.Paths.Keystore == "" || opts.Paths.Database == "" {
		return nil, fmt.Errorf("%w: daemon needs keystore and database paths", config.ErrInvalid)
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.LocalAddrs == nil {
		opts.LocalAddrs = interfaceAddrs
	}
	if opts.Clipboard == nil {
		opts.Clipboard = clipboard.Detect
	}
	return &Daemon{opts: opts, log: opts.Logger, hub: newHub()}, nil
}

// Run serves ln until ctx is done, then stops the node and every goroutine.
func (d *Daemon) Run(ctx context.Context, ln net.Listener) error {
	err := ipc.NewServer(d, d, d.log).Serve(ctx, ln)
	d.shutdown()
	return err
}

func (d *Daemon) shutdown() {
	d.mu.Lock()
	n := d.node
	d.node, d.stopped = nil, true
	d.mu.Unlock()
	if n != nil {
		n.close()
	}
	d.hub.close()
}

// Subscribe implements ipc.EventSource.
func (d *Daemon) Subscribe() (<-chan ipc.Event, func()) { return d.hub.subscribe() }

// unlockedMethods need the identity (the daemon must be unlocked).
var unlockedMethods = map[string]bool{
	ipc.MethodInvite: true, ipc.MethodPair: true, ipc.MethodConfirm: true,
	ipc.MethodReject: true, ipc.MethodPeers: true, ipc.MethodRevoke: true,
	ipc.MethodSend: true, ipc.MethodHistory: true,
	ipc.MethodSendFile: true, ipc.MethodTransfers: true, ipc.MethodAcceptFile: true, ipc.MethodCancelTransfer: true,
	ipc.MethodClipboard: true,
}

// Call implements ipc.Handler.
func (d *Daemon) Call(ctx context.Context, method string, params ipc.Params) (any, error) {
	switch method {
	case ipc.MethodStatus:
		return d.status()
	case ipc.MethodUnlock:
		var p ipc.UnlockParams
		if err := params.Decode(&p); err != nil {
			return nil, err
		}
		defer clear(p.Passphrase)
		return nil, d.Unlock(p.Passphrase)
	}
	if !unlockedMethods[method] {
		return nil, fmt.Errorf("%w: %q", ipc.ErrUnknownMethod, method)
	}
	n, err := d.unlocked()
	if err != nil {
		return nil, err
	}
	return n.call(ctx, method, params, d.opts.LocalAddrs)
}

func (d *Daemon) unlocked() (*node, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.node == nil {
		return nil, ipc.ErrLocked
	}
	return d.node, nil
}

// Unlock decrypts the identity with passphrase and starts the node. The
// caller owns (and should wipe) passphrase.
//
// The slow part (Argon2id, opening storage, binding the socket) runs without
// d.mu, so status and other calls keep answering "locked" meanwhile;
// unlockMu only serialises concurrent unlock attempts.
func (d *Daemon) Unlock(passphrase []byte) error {
	d.unlockMu.Lock()
	defer d.unlockMu.Unlock()
	if err := d.checkUnlockable(); err != nil {
		return err
	}
	if _, err := os.Stat(d.opts.Paths.Keystore); errors.Is(err, fs.ErrNotExist) {
		return ipc.ErrNotInitialized
	}
	id, err := crypto.LoadIdentity(d.opts.Paths.Keystore, passphrase)
	if err != nil {
		return keystoreError(err)
	}
	n, err := startNode(id, d.opts, d.hub, d.log)
	if err != nil {
		id.Wipe()
		if errors.Is(err, storage.ErrLocked) {
			return fmt.Errorf("%w: %w", ipc.ErrDatabaseLocked, err)
		}
		return fmt.Errorf("%w: start node: %w", ipc.ErrInternal, err)
	}

	d.mu.Lock()
	stopped := d.stopped
	if !stopped {
		d.node = n
	}
	d.mu.Unlock()
	if stopped {
		n.close()
		return fmt.Errorf("%w: daemon is shutting down", ipc.ErrInternal)
	}
	d.log.Info("identity unlocked", "node", n.self.String())
	d.hub.publish(ipc.Event{Kind: ipc.EventUnlocked, Peer: n.self.String()})
	return nil
}

func (d *Daemon) checkUnlockable() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.stopped:
		return fmt.Errorf("%w: daemon is shutting down", ipc.ErrInternal)
	case d.node != nil:
		return ipc.ErrAlreadyUnlocked
	}
	return nil
}

func keystoreError(err error) error {
	switch {
	case errors.Is(err, crypto.ErrWrongPassphrase),
		errors.Is(err, crypto.ErrPassphraseRequired),
		errors.Is(err, crypto.ErrNotEncrypted):
		return ipc.ErrBadPassphrase
	case errors.Is(err, crypto.ErrInsecurePermissions), errors.Is(err, crypto.ErrCorruptKeyFile):
		return fmt.Errorf("%w: %w", ipc.ErrBadRequest, err)
	}
	return err
}

func (d *Daemon) status() (ipc.StatusResult, error) {
	_, err := os.Stat(d.opts.Paths.Keystore)
	st := ipc.StatusResult{Initialized: err == nil}
	n, err := d.unlocked()
	if err != nil {
		return st, nil
	}
	return n.status(st)
}
