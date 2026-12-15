// Package config resolves GhostLink's on-disk locations (XDG on Linux, the
// platform equivalents elsewhere, or everything under $GHOSTLINK_HOME) and
// loads the optional YAML configuration file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"go.yaml.in/yaml/v3"
)

const (
	// EnvHome puts every GhostLink file under one directory. It lets two
	// nodes run side by side on one machine and keeps tests hermetic.
	EnvHome = "GHOSTLINK_HOME"

	// DefaultListenAddr listens on every IPv4 interface on a random port.
	DefaultListenAddr = "0.0.0.0:0"

	appDir         = "ghostlink"
	configFileName = "config.yaml"
	keystoreName   = "identity.key"
	databaseName   = "ghostlink.db"
	socketName     = "ghostlink.sock"
	maxConfigSize  = 64 * 1024
)

// ErrInvalid reports an unusable path or configuration value.
var ErrInvalid = errors.New("config: invalid")

// Env is the slice of the process environment that path resolution needs.
type Env interface {
	Getenv(key string) string
	UserHomeDir() (string, error)
	UserConfigDir() (string, error)
}

// OSEnv reads the real process environment.
type OSEnv struct{}

func (OSEnv) Getenv(k string) string         { return os.Getenv(k) }
func (OSEnv) UserHomeDir() (string, error)   { return os.UserHomeDir() }
func (OSEnv) UserConfigDir() (string, error) { return os.UserConfigDir() }

// Paths are the absolute locations of GhostLink's files.
type Paths struct {
	ConfigFile string
	Keystore   string
	Database   string
	Socket     string
	Downloads  string // default downloads directory (config may override)
}

// ResolvePaths computes Paths from env.
func ResolvePaths(env Env) (Paths, error) {
	if home := env.Getenv(EnvHome); home != "" {
		if !filepath.IsAbs(home) {
			return Paths{}, fmt.Errorf("%w: %s must be an absolute path, got %q", ErrInvalid, EnvHome, home)
		}
		home = filepath.Clean(home)
		return Paths{
			ConfigFile: filepath.Join(home, configFileName),
			Keystore:   filepath.Join(home, keystoreName),
			Database:   filepath.Join(home, databaseName),
			Socket:     filepath.Join(home, "run", socketName),
			Downloads:  filepath.Join(home, "downloads"),
		}, nil
	}

	userHome, err := env.UserHomeDir()
	if err != nil {
		return Paths{}, fmt.Errorf("config: home directory: %w", err)
	}
	cfgRoot, err := env.UserConfigDir()
	if err != nil {
		return Paths{}, fmt.Errorf("config: config directory: %w", err)
	}
	configDir := filepath.Join(cfgRoot, appDir)
	data := dataDir(env, userHome, configDir)

	runDir := filepath.Join(data, "run")
	if xdg := env.Getenv("XDG_RUNTIME_DIR"); xdg != "" && filepath.IsAbs(xdg) {
		runDir = filepath.Join(xdg, appDir)
	}
	return Paths{
		ConfigFile: filepath.Join(configDir, configFileName),
		Keystore:   filepath.Join(data, keystoreName),
		Database:   filepath.Join(data, databaseName),
		Socket:     filepath.Join(runDir, socketName),
		Downloads:  filepath.Join(userHome, "Downloads", "GhostLink"),
	}, nil
}

// dataDir follows XDG on Unix-likes other than macOS; macOS and Windows keep
// data next to the config (Application Support / AppData).
func dataDir(env Env, userHome, configDir string) string {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return configDir
	}
	if xdg := env.Getenv("XDG_DATA_HOME"); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, appDir)
	}
	return filepath.Join(userHome, ".local", "share", appDir)
}

// Config is the user-editable configuration. Fields for later features
// (file auto-accept, clipboard) are added in the stages that use them.
type Config struct {
	ListenAddr    string `yaml:"listen_addr"`
	DownloadsDir  string `yaml:"downloads_dir"`
	EphemeralChat bool   `yaml:"ephemeral_chat"`
	MDNS          bool   `yaml:"mdns"`
	LogLevel      string `yaml:"log_level"`
	// AutoAcceptFiles accepts files from every paired device without asking.
	AutoAcceptFiles bool `yaml:"auto_accept_files"`
	// Clipboard syncs the clipboard with paired devices (off by default: the
	// clipboard often holds secrets). `ghostlink clipboard on|off` toggles it.
	Clipboard bool `yaml:"clipboard"`
	// STUNServers ("host:port") tell this node its public address, so peers
	// can reach it over the internet. They learn that address (nothing else);
	// an empty list turns it off.
	STUNServers []string `yaml:"stun_servers"`
}

// DefaultSTUNServers are well-known public STUN servers.
var DefaultSTUNServers = []string{"stun.l.google.com:19302", "stun.cloudflare.com:3478"}

// Default returns the configuration used when no file exists.
func Default(p Paths) Config {
	return Config{
		ListenAddr:   DefaultListenAddr,
		DownloadsDir: p.Downloads,
		MDNS:         true,
		LogLevel:     "info",
		STUNServers:  slices.Clone(DefaultSTUNServers),
	}
}

// MDNSEnabled reports whether LAN discovery should run.
func (c Config) MDNSEnabled() bool { return c.MDNS }

// Load reads p.ConfigFile over the defaults (keys absent from the file keep
// their default). A missing file is not an error. Unknown keys are rejected
// so a typo does not silently fall back to a default.
func Load(p Paths) (Config, error) {
	cfg := Default(p)
	data, err := readLimited(p.ConfigFile)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return Config{}, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("%w: %s: %w", ErrInvalid, p.ConfigFile, err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the config file path
	if err != nil {
		return nil, fmt.Errorf("config: open %s: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	if len(data) > maxConfigSize {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalid, path, maxConfigSize)
	}
	return data, nil
}

// Validate checks every field.
func (c Config) Validate() error {
	if _, err := netip.ParseAddrPort(c.ListenAddr); err != nil {
		return fmt.Errorf("%w: listen_addr %q: %w", ErrInvalid, c.ListenAddr, err)
	}
	if !filepath.IsAbs(c.DownloadsDir) {
		return fmt.Errorf("%w: downloads_dir must be absolute, got %q", ErrInvalid, c.DownloadsDir)
	}
	for _, s := range c.STUNServers {
		if _, _, err := net.SplitHostPort(s); err != nil {
			return fmt.Errorf("%w: stun_servers entry %q (want host:port): %w", ErrInvalid, s, err)
		}
	}
	_, err := c.SlogLevel()
	return err
}

// SlogLevel maps LogLevel to a slog.Level.
func (c Config) SlogLevel() (slog.Level, error) {
	switch c.LogLevel {
	case "debug":
		return slog.LevelDebug, nil
	case "info", "":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("%w: log_level %q (want debug, info, warn or error)", ErrInvalid, c.LogLevel)
}
