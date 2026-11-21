// Package transport carries GhostLink sessions over QUIC. TLS 1.3 uses
// ephemeral self-signed certificates and is not verified; instead every
// connection runs a Noise XX handshake on stream 0 whose prologue is the TLS
// exporter value, which authenticates the peer and binds it to this exact
// TLS session. Application streams are only admitted once both sides trust
// each other (SAS verified).
package transport

import (
	"errors"

	"github.com/quic-go/quic-go"
)

// Connection close codes (QUIC application error codes).
const (
	ErrCodeNone           quic.ApplicationErrorCode = 0x0
	ErrCodeProtocol       quic.ApplicationErrorCode = 0x1
	ErrCodeHandshake      quic.ApplicationErrorCode = 0x2
	ErrCodeDuplicate      quic.ApplicationErrorCode = 0x3
	ErrCodeRejected       quic.ApplicationErrorCode = 0x4
	ErrCodeShutdown       quic.ApplicationErrorCode = 0x5
	ErrCodeUnexpectedPeer quic.ApplicationErrorCode = 0x6
	ErrCodeBusy           quic.ApplicationErrorCode = 0x7
	ErrCodeTimeout        quic.ApplicationErrorCode = 0x8
)

// Stream reset codes.
const (
	StreamErrUnauthorized quic.StreamErrorCode = 0x10
	StreamErrBadKind      quic.StreamErrorCode = 0x11
	StreamErrClosed       quic.StreamErrorCode = 0x12
)

var (
	ErrUnverified     = errors.New("transport: session is not authenticated (SAS not confirmed)")
	ErrSessionClosed  = errors.New("transport: session closed")
	ErrSelfConnect    = errors.New("transport: connected to ourselves")
	ErrUnexpectedPeer = errors.New("transport: peer is not the expected node")
	ErrClosed         = errors.New("transport: transport closed")
	ErrInvalidConfig  = errors.New("transport: invalid config")
	errProtocol       = errors.New("transport: protocol violation")
	errUntrusted      = errors.New("transport: peer is not trusted")
	errNoEndpoints    = errors.New("transport: no known endpoints")
	errBusy           = errors.New("transport: too many unverified peers")
)
