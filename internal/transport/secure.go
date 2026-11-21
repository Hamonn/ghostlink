package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
	"github.com/quic-go/quic-go"
)

const (
	alpn         = "ghostlink/1"
	bindingLabel = "ghostlink-noise-binding"
	bindingSize  = crypto.PrologueSize
	certValidity = 365 * 24 * time.Hour

	keepAlivePeriod      = 15 * time.Second
	maxIdleTimeout       = 45 * time.Second
	handshakeIdleTimeout = 10 * time.Second
	maxIncomingStreams   = 64

	controlStreamID quic.StreamID = 0
)

func quicConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:  handshakeIdleTimeout,
		MaxIdleTimeout:        maxIdleTimeout,
		KeepAlivePeriod:       keepAlivePeriod,
		MaxIncomingStreams:    maxIncomingStreams,
		MaxIncomingUniStreams: -1, // GhostLink only uses bidirectional streams
	}
}

// newTLSConfigs creates an in-memory self-signed Ed25519 certificate and the
// matching server/client TLS 1.3 configs.
func newTLSConfigs() (server, client *tls.Config, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("transport: generate TLS key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("transport: generate serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "ghostlink"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(certValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("transport: create certificate: %w", err)
	}

	server = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		NextProtos:   []string{alpn},
		MinVersion:   tls.VersionTLS13,
	}
	client = &tls.Config{
		// #nosec G402 -- the peer is authenticated by Noise XX, whose prologue
		// is this TLS session's exporter; a MITM yields mismatched exporters.
		InsecureSkipVerify: true,
		NextProtos:         []string{alpn},
		MinVersion:         tls.VersionTLS13,
	}
	return server, client, nil
}

// exportBinding derives the 32-byte channel binding used as Noise prologue.
func exportBinding(cs tls.ConnectionState) ([]byte, error) {
	if cs.Version != tls.VersionTLS13 {
		return nil, fmt.Errorf("transport: TLS version %#x, want 1.3", cs.Version)
	}
	if cs.NegotiatedProtocol != alpn {
		return nil, fmt.Errorf("transport: negotiated ALPN %q, want %q", cs.NegotiatedProtocol, alpn)
	}
	b, err := cs.ExportKeyingMaterial(bindingLabel, nil, bindingSize)
	if err != nil {
		return nil, fmt.Errorf("transport: export keying material: %w", err)
	}
	return b, nil
}

// streamRWC adapts a QUIC stream for protocol.FrameReadWriter. Close also
// cancels the read side, so a blocked Read returns (needed for handshake
// cancellation and stream teardown).
type streamRWC struct{ *quic.Stream }

func (s streamRWC) Close() error {
	s.CancelRead(StreamErrClosed)
	return s.Stream.Close()
}

// secure runs the Noise XX handshake on the control stream of conn. On any
// failure conn is closed.
func (t *Transport) secure(ctx context.Context, conn *quic.Conn, role crypto.Role) (*Session, error) {
	fail := func(code quic.ApplicationErrorCode, err error) (*Session, error) {
		_ = conn.CloseWithError(code, "handshake failed")
		return nil, fmt.Errorf("transport: secure %v: %w", conn.RemoteAddr(), err)
	}
	binding, err := exportBinding(conn.ConnectionState().TLS)
	if err != nil {
		return fail(ErrCodeHandshake, err)
	}
	hctx, cancel := context.WithTimeout(ctx, t.cfg.HandshakeTimeout)
	defer cancel()

	stream, err := openControlStream(hctx, conn, role)
	if err != nil {
		return fail(ErrCodeProtocol, err)
	}
	control := protocol.NewFrameReadWriter(streamRWC{stream})
	ns, err := crypto.Handshake(hctx, protocol.NewHandshakeConn(control), role, t.cfg.Identity, binding)
	if err != nil {
		return fail(ErrCodeHandshake, err)
	}
	defer ns.Close() // variant A: Noise authenticates, QUIC/TLS carries the data

	peerKey := ns.PeerStatic()
	if peerKey == t.cfg.Identity.NoisePublic {
		return fail(ErrCodeHandshake, ErrSelfConnect)
	}
	dialer := t.self
	if role == crypto.RoleResponder {
		dialer = crypto.NodeIDFromPublicKey(peerKey)
	}
	key := connKey{dialer: dialer, hash: ns.HandshakeHash()}
	return newSession(t, conn, control, peerKey, ns.SAS(), key), nil
}

func openControlStream(ctx context.Context, conn *quic.Conn, role crypto.Role) (*quic.Stream, error) {
	if role == crypto.RoleInitiator {
		return conn.OpenStreamSync(ctx)
	}
	st, err := conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	if st.StreamID() != controlStreamID {
		st.CancelRead(StreamErrBadKind)
		st.CancelWrite(StreamErrBadKind)
		return nil, fmt.Errorf("%w: first stream is %d, want control stream 0", errProtocol, st.StreamID())
	}
	return st, nil
}
