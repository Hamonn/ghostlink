package crypto

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/flynn/noise"
)

// PrologueSize is the required prologue length: the 32-byte TLS exporter
// value ExportKeyingMaterial("ghostlink-noise-binding", nil, 32).
const PrologueSize = 32

// xxMessageCount is the number of messages in the XX pattern
// (-> e; <- e, ee, s, es; -> s, se).
const xxMessageCount = 3

// cipherSuite is Noise_XX_25519_ChaChaPoly_BLAKE2s.
var cipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

var (
	ErrInvalidPrologue   = errors.New("crypto: prologue must be exactly 32 bytes")
	ErrInvalidRole       = errors.New("crypto: invalid handshake role")
	ErrHandshakeFailed   = errors.New("crypto: noise handshake failed")
	ErrUnexpectedPayload = errors.New("crypto: handshake message carried application payload")
)

// Role selects which side of the handshake this node plays.
type Role uint8

const (
	RoleInitiator Role = iota + 1
	RoleResponder
)

// MessageConn transports discrete handshake messages. protocol.HandshakeConn
// implements it on top of MsgHandshake frames.
type MessageConn interface {
	WriteMessage(msg []byte) error
	ReadMessage() ([]byte, error)
	io.Closer
}

// Handshake runs Noise_XX_25519_ChaChaPoly_BLAKE2s over conn with the given
// 32-byte channel-binding prologue. No application payload is sent or accepted
// during the handshake.
//
// The returned Session only proves the peer holds the private key for
// PeerStatic(); the caller must still authorise that key (TOFU / SAS) before
// exchanging application data.
//
// On failure or context cancellation conn is closed, since a half-finished
// handshake leaves it unusable.
func Handshake(ctx context.Context, conn MessageConn, role Role, id *Identity, prologue []byte) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("crypto: handshake: %w", err)
	}
	hs, err := newHandshakeState(role, id, prologue)
	if err != nil {
		return nil, err
	}

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	sess, err := runXX(conn, hs, role == RoleInitiator)
	if !stop() {
		// The context fired and closed conn; discard (and wipe) any session.
		if sess != nil {
			sess.Close()
		}
		return nil, fmt.Errorf("crypto: handshake aborted: %w", ctx.Err())
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return sess, nil
}

func newHandshakeState(role Role, id *Identity, prologue []byte) (*noise.HandshakeState, error) {
	if role != RoleInitiator && role != RoleResponder {
		return nil, fmt.Errorf("%w: %d", ErrInvalidRole, role)
	}
	if id == nil {
		return nil, fmt.Errorf("%w: nil identity", ErrInvalidIdentity)
	}
	if len(prologue) != PrologueSize {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidPrologue, len(prologue))
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Random:        rand.Reader,
		Pattern:       noise.HandshakeXX,
		Initiator:     role == RoleInitiator,
		Prologue:      bytes.Clone(prologue),
		StaticKeypair: id.noiseKeypair(),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: init: %w", ErrHandshakeFailed, err)
	}
	return hs, nil
}

func runXX(conn MessageConn, hs *noise.HandshakeState, initiator bool) (*Session, error) {
	var cs1, cs2 *noise.CipherState
	for i := range xxMessageCount {
		var err error
		if weWrite := (i%2 == 0) == initiator; weWrite {
			cs1, cs2, err = writeStep(conn, hs)
		} else {
			cs1, cs2, err = readStep(conn, hs)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: message %d: %w", ErrHandshakeFailed, i+1, err)
		}
	}
	if cs1 == nil || cs2 == nil {
		return nil, fmt.Errorf("%w: handshake ended without transport keys", ErrHandshakeFailed)
	}

	peer := hs.PeerStatic()
	if len(peer) != KeySize {
		return nil, fmt.Errorf("%w: peer static key is %d bytes", ErrHandshakeFailed, len(peer))
	}
	// Split() yields (initiator->responder, responder->initiator).
	send, recv := cs1, cs2
	if !initiator {
		send, recv = cs2, cs1
	}
	return &Session{
		send:          newSecureCipher(send),
		recv:          newSecureCipher(recv),
		handshakeHash: bytes.Clone(hs.ChannelBinding()),
		peerStatic:    [KeySize]byte(peer),
	}, nil
}

func writeStep(conn MessageConn, hs *noise.HandshakeState) (*noise.CipherState, *noise.CipherState, error) {
	msg, cs1, cs2, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("build: %w", err)
	}
	if err := conn.WriteMessage(msg); err != nil {
		return nil, nil, fmt.Errorf("send: %w", err)
	}
	return cs1, cs2, nil
}

func readStep(conn MessageConn, hs *noise.HandshakeState) (*noise.CipherState, *noise.CipherState, error) {
	msg, err := conn.ReadMessage()
	if err != nil {
		return nil, nil, fmt.Errorf("receive: %w", err)
	}
	if len(msg) > noise.MaxMsgLen {
		return nil, nil, fmt.Errorf("%w: %d bytes", ErrMessageTooLarge, len(msg))
	}
	payload, cs1, cs2, err := hs.ReadMessage(nil, msg)
	if err != nil {
		return nil, nil, fmt.Errorf("process: %w", err)
	}
	if len(payload) != 0 {
		return nil, nil, ErrUnexpectedPayload
	}
	return cs1, cs2, nil
}
