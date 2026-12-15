package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/hamonn/ghostlink/internal/clipboard"
	"github.com/hamonn/ghostlink/internal/config"
	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/ipc"
)

const (
	// EnvPassphraseFile names a file holding the keystore passphrase, for
	// daemons started at login without a terminal.
	EnvPassphraseFile = "GHOSTLINK_PASSPHRASE_FILE"

	minPassphraseLen  = 8
	maxPassphraseFile = 4096
)

// app carries the CLI's I/O and environment so commands are testable.
type app struct {
	in     *bufio.Reader
	inFile *os.File // non-nil when stdin is a real file (for terminal detection)
	out    io.Writer
	errOut io.Writer // prompts and diagnostics
	env    config.Env

	home    string                  // --home flag
	kdfOpts []crypto.KeystoreOption // tests use cheap Argon2 parameters
	// clipboard overrides the daemon's clipboard backend (tests); nil detects it.
	clipboard func() (clipboard.Backend, error)
}

func newApp(in io.Reader, out, errOut io.Writer, env config.Env) *app {
	a := &app{in: bufio.NewReader(in), out: out, errOut: errOut, env: env}
	if f, ok := in.(*os.File); ok {
		a.inFile = f
	}
	return a
}

// homeEnv lets --home override GHOSTLINK_HOME.
type homeEnv struct {
	config.Env
	home string
}

func (e homeEnv) Getenv(k string) string {
	if k == config.EnvHome && e.home != "" {
		return e.home
	}
	return e.Env.Getenv(k)
}

func (a *app) paths() (config.Paths, error) {
	home := a.home
	if home != "" {
		abs, err := filepath.Abs(home)
		if err != nil {
			return config.Paths{}, fmt.Errorf("--home: %w", err)
		}
		home = abs
	}
	return config.ResolvePaths(homeEnv{Env: a.env, home: home})
}

func (a *app) client(ctx context.Context) (*ipc.Client, config.Paths, error) {
	p, err := a.paths()
	if err != nil {
		return nil, p, err
	}
	c, err := ipc.Dial(ctx, p.Socket)
	return c, p, err
}

func (a *app) interactive() bool {
	return a.inFile != nil && term.IsTerminal(int(a.inFile.Fd()))
}

// readLine reads one line from stdin without the trailing newline.
func (a *app) readLine() (string, error) {
	line, err := a.in.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", fmt.Errorf("read input: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// confirm asks a yes/no question; anything but y/yes is "no".
func (a *app) confirm(question string) (bool, error) {
	fmt.Fprintf(a.errOut, "%s [y/N] ", question)
	ans, err := a.readLine()
	if err != nil {
		return false, err
	}
	ans = strings.ToLower(strings.TrimSpace(ans))
	return ans == "y" || ans == "yes", nil
}

// passphrase returns the keystore passphrase from $GHOSTLINK_PASSPHRASE_FILE,
// the terminal (no echo) or a line of stdin. The caller must clear it.
func (a *app) passphrase(prompt string) ([]byte, error) {
	if path := a.env.Getenv(EnvPassphraseFile); path != "" {
		return readPassphraseFile(path)
	}
	fmt.Fprint(a.errOut, prompt)
	if a.interactive() {
		pw, err := term.ReadPassword(int(a.inFile.Fd()))
		fmt.Fprintln(a.errOut)
		if err != nil {
			return nil, fmt.Errorf("read passphrase: %w", err)
		}
		return pw, nil
	}
	line, err := a.readLine()
	if err != nil {
		return nil, err
	}
	return []byte(line), nil
}

// newPassphrase asks twice and enforces a minimum length.
func (a *app) newPassphrase() ([]byte, error) {
	pw, err := a.passphrase("New passphrase: ")
	if err != nil {
		return nil, err
	}
	if utf8.RuneCount(pw) < minPassphraseLen {
		clear(pw)
		return nil, fmt.Errorf("passphrase must be at least %d characters", minPassphraseLen)
	}
	if a.env.Getenv(EnvPassphraseFile) != "" {
		return pw, nil
	}
	again, err := a.passphrase("Repeat passphrase: ")
	if err != nil {
		clear(pw)
		return nil, err
	}
	defer clear(again)
	if !bytes.Equal(pw, again) {
		clear(pw)
		return nil, errors.New("passphrases do not match")
	}
	return pw, nil
}

func readPassphraseFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a passphrase file the user named
	if err != nil {
		return nil, fmt.Errorf("%s: %w", EnvPassphraseFile, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", EnvPassphraseFile, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %s is not a regular file", EnvPassphraseFile, path)
	}
	if fi.Mode().Perm()&0o077 != 0 && runtime.GOOS != "windows" {
		return nil, fmt.Errorf("%s: %s is readable by others (chmod 600 it)", EnvPassphraseFile, path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPassphraseFile+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", EnvPassphraseFile, err)
	}
	if len(data) > maxPassphraseFile {
		clear(data)
		return nil, fmt.Errorf("%s: file too large", EnvPassphraseFile)
	}
	return bytes.TrimRight(data, "\r\n"), nil
}

// inReader is the UI's key source: the terminal when stdin is one.
func (a *app) inReader() io.Reader {
	if a.inFile != nil {
		return a.inFile
	}
	return a.in
}

// copyText puts text on the local clipboard (the same backend clipboard sync
// uses: wl-copy on Wayland).
func (a *app) copyText(ctx context.Context, text string) error {
	open := a.clipboard
	if open == nil {
		open = clipboard.Detect
	}
	b, err := open()
	if err != nil {
		return err
	}
	return b.Write(ctx, clipboard.Item{MIME: clipboard.MIMEText, Data: []byte(text)})
}
