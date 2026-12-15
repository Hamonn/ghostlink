// Package ipc is the local control channel between the GhostLink daemon and
// its clients (CLI, TUI). Messages are length-prefixed CBOR over a Unix
// domain socket that only the owning user can reach (0700 dir, 0600 socket).
//
// A connection carries sequential request/response pairs. Calling the
// "subscribe" method turns the connection into a one-way event stream.
package ipc

import (
	"errors"
	"time"
)

// Method names understood by the daemon.
const (
	MethodStatus  = "status"
	MethodUnlock  = "unlock"
	MethodInvite  = "invite"
	MethodPair    = "pair"
	MethodConfirm = "confirm"
	MethodReject  = "reject"
	MethodPeers   = "peers"
	MethodRevoke  = "revoke"
	MethodSend    = "send"
	MethodHistory = "history"

	MethodSendFile       = "send_file"
	MethodTransfers      = "transfers"
	MethodAcceptFile     = "accept_file"
	MethodCancelTransfer = "cancel_transfer"

	MethodClipboard = "clipboard"
	MethodSubscribe = "subscribe" // handled by Server itself
)

// Error is a failure reported by the daemon. Errors compare equal (errors.Is)
// when their codes match, so clients can test against the sentinels below.
type Error struct {
	Code    string `cbor:"1,keyasint"`
	Message string `cbor:"2,keyasint,omitempty"`
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "ghostlink: " + e.Code
}

// Is matches any *Error with the same code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

// Errors the daemon reports to clients. Daemon code wraps these (fmt.Errorf
// with %w) to add context; any other error is reported as ErrInternal with
// its text withheld.
var (
	ErrLocked          = &Error{Code: "locked", Message: "identity is locked (run `ghostlink unlock`)"}
	ErrNotInitialized  = &Error{Code: "not_initialized", Message: "no identity yet (run `ghostlink init`)"}
	ErrAlreadyUnlocked = &Error{Code: "already_unlocked", Message: "identity is already unlocked"}
	ErrBadPassphrase   = &Error{Code: "bad_passphrase", Message: "wrong passphrase or corrupted keystore"}
	ErrBadRequest      = &Error{Code: "bad_request", Message: "bad request"}
	ErrUnknownMethod   = &Error{Code: "unknown_method", Message: "unknown method"}
	ErrNotFound        = &Error{Code: "not_found", Message: "peer not found"}
	ErrAmbiguous       = &Error{Code: "ambiguous", Message: "peer reference matches several peers"}
	ErrUnreachable     = &Error{Code: "unreachable", Message: "peer unreachable"}
	ErrUnexpectedPeer  = &Error{Code: "unexpected_peer", Message: "a different node answered at the invite's address"}
	ErrSASChanged      = &Error{Code: "sas_changed", Message: "the pairing session changed since its words were shown; compare again"}
	ErrDatabaseLocked  = &Error{Code: "database_locked", Message: "the database is in use by another GhostLink process"}
	// ErrNoTransfer shares ErrNotFound's code, so errors.Is matches either.
	ErrNoTransfer  = &Error{Code: "not_found", Message: "no such transfer"}
	ErrNoClipboard = &Error{Code: "clipboard_unavailable", Message: "no clipboard is available to this daemon"}
	ErrInternal    = &Error{Code: "internal", Message: "internal daemon error (see daemon log)"}
)

// Local (client-side) failures.
var (
	ErrNotRunning      = errors.New("ipc: daemon is not running (start it with `ghostlink daemon`)")
	ErrAlreadyRunning  = errors.New("ipc: another daemon is already listening on the socket")
	ErrMessageTooLarge = errors.New("ipc: message exceeds size limit")
	errProtocol        = errors.New("ipc: protocol violation")
)

// SASInfo is a short authentication string to compare between devices.
type SASInfo struct {
	Digits string   `cbor:"1,keyasint"`
	Words  []string `cbor:"2,keyasint"`
}

// EventKind classifies an Event.
type EventKind string

const (
	EventPeerPending       EventKind = "peer_pending"
	EventPeerAuthenticated EventKind = "peer_authenticated"
	EventPeerDisconnected  EventKind = "peer_disconnected"
	EventUnlocked          EventKind = "unlocked"
	EventChatMessage       EventKind = "chat_message" // incoming message (Chat set)
	EventChatStatus        EventKind = "chat_status"  // outgoing message status change (Chat set, no text)

	// File transfers (Transfer set).
	EventTransferOffer     EventKind = "transfer_offer"    // incoming offer awaits accept_file / cancel_transfer
	EventTransferProgress  EventKind = "transfer_progress" // started (Offset = resume point) or progressed
	EventTransferDone      EventKind = "transfer_done"     // incoming: Path is where it was saved
	EventTransferFailed    EventKind = "transfer_failed"   // Reason says why
	EventTransferCancelled EventKind = "transfer_cancelled"

	// Clipboard sync (Clipboard set; never the content).
	EventClipboard EventKind = "clipboard"
)

// Event is pushed to subscribers.
type Event struct {
	Kind      EventKind      `cbor:"1,keyasint"`
	Peer      string         `cbor:"2,keyasint,omitempty"`
	Alias     string         `cbor:"3,keyasint,omitempty"`
	Remote    string         `cbor:"4,keyasint,omitempty"`
	SAS       *SASInfo       `cbor:"5,keyasint,omitempty"`
	Chat      *ChatEntry     `cbor:"6,keyasint,omitempty"`
	Transfer  *TransferInfo  `cbor:"7,keyasint,omitempty"`
	Clipboard *ClipboardInfo `cbor:"8,keyasint,omitempty"`
}

// StatusResult answers MethodStatus.
type StatusResult struct {
	Initialized bool   `cbor:"1,keyasint"`
	Unlocked    bool   `cbor:"2,keyasint"`
	NodeID      string `cbor:"3,keyasint,omitempty"`
	ListenAddr  string `cbor:"4,keyasint,omitempty"`
	Peers       int    `cbor:"5,keyasint"`
	Online      int    `cbor:"6,keyasint"`
	Pending     int    `cbor:"7,keyasint"`
	PublicAddr  string `cbor:"8,keyasint,omitempty"` // from STUN, if known
}

// UnlockParams carries the keystore passphrase. It is never logged; the
// daemon and client clear the buffers they own after use, which is
// best-effort only (Go's runtime may keep copies until memory is reused).
type UnlockParams struct {
	Passphrase []byte `cbor:"1,keyasint"`
}

// InviteResult answers MethodInvite.
type InviteResult struct {
	Invite string `cbor:"1,keyasint"`
	Addrs  int    `cbor:"2,keyasint"` // dialable addresses inside the invite
}

// PairParams starts pairing with the node behind an invite. Addr optionally
// overrides the invite's addresses (e.g. a VPN or loopback address).
type PairParams struct {
	Invite string `cbor:"1,keyasint"`
	Addr   string `cbor:"2,keyasint,omitempty"`
}

// PairResult reports the connected peer and the SAS to compare.
type PairResult struct {
	Peer           string  `cbor:"1,keyasint"`
	Remote         string  `cbor:"2,keyasint"`
	SAS            SASInfo `cbor:"3,keyasint"`
	AlreadyTrusted bool    `cbor:"4,keyasint"`
}

// PeerRef names a peer by full NodeID, unique NodeID prefix or alias.
type PeerRef struct {
	Peer  string `cbor:"1,keyasint"`
	Alias string `cbor:"2,keyasint,omitempty"` // MethodConfirm only
	// SAS is the code the user compared (MethodConfirm, required). The daemon
	// refuses to trust a session whose SAS differs, e.g. because the peer
	// reconnected between display and confirmation.
	SAS *SASInfo `cbor:"3,keyasint,omitempty"`
}

// PeerInfo describes a trusted peer.
type PeerInfo struct {
	NodeID     string    `cbor:"1,keyasint"`
	Alias      string    `cbor:"2,keyasint,omitempty"`
	Online     bool      `cbor:"3,keyasint"`
	VerifiedAt time.Time `cbor:"4,keyasint"`
	LastSeen   time.Time `cbor:"5,keyasint,omitempty"`
	Endpoints  []string  `cbor:"6,keyasint,omitempty"`
}

// PendingInfo describes a connected peer awaiting SAS confirmation.
type PendingInfo struct {
	NodeID string  `cbor:"1,keyasint"`
	Remote string  `cbor:"2,keyasint"`
	SAS    SASInfo `cbor:"3,keyasint"`
}

// PeersResult answers MethodPeers.
type PeersResult struct {
	Trusted []PeerInfo    `cbor:"1,keyasint,omitempty"`
	Pending []PendingInfo `cbor:"2,keyasint,omitempty"`
}

// Chat message directions and statuses as shown to clients.
const (
	DirectionIn  = "in"
	DirectionOut = "out"

	StatusPending   = "pending"
	StatusSent      = "sent"
	StatusDelivered = "delivered"
	StatusFailed    = "failed"
)

// ChatEntry is one chat message.
type ChatEntry struct {
	ID        string    `cbor:"1,keyasint"` // hex
	Peer      string    `cbor:"2,keyasint"`
	Direction string    `cbor:"3,keyasint"`
	Text      string    `cbor:"4,keyasint,omitempty"`
	SentAt    time.Time `cbor:"5,keyasint"`
	Status    string    `cbor:"6,keyasint"`
}

// SendParams sends Text to a trusted peer. Delivery is asynchronous: the
// result is Pending until the peer acknowledges it.
type SendParams struct {
	Peer string `cbor:"1,keyasint"`
	Text string `cbor:"2,keyasint"`
}

// HistoryParams pages backwards through a peer's chat history.
type HistoryParams struct {
	Peer   string    `cbor:"1,keyasint"`
	Limit  int       `cbor:"2,keyasint,omitempty"` // default 50
	Before time.Time `cbor:"3,keyasint,omitempty"` // zero: newest
}

// HistoryResult lists messages oldest first.
type HistoryResult struct {
	Messages []ChatEntry `cbor:"1,keyasint,omitempty"`
}

// TransferInfo describes a file or directory transfer.
type TransferInfo struct {
	ID        string `cbor:"1,keyasint"` // hex
	Peer      string `cbor:"2,keyasint"`
	Direction string `cbor:"3,keyasint"` // DirectionIn / DirectionOut
	Name      string `cbor:"4,keyasint"`
	Size      uint64 `cbor:"5,keyasint"`
	Offset    uint64 `cbor:"6,keyasint"`
	IsDir     bool   `cbor:"7,keyasint,omitempty"`
	State     string `cbor:"8,keyasint"` // pending, queued, paused, active, cancelled, failed
	Reason    string `cbor:"9,keyasint,omitempty"`
	Path      string `cbor:"10,keyasint,omitempty"`
}

// SendFileParams queues Path (absolute; a file or a directory) for Peer.
type SendFileParams struct {
	Peer string `cbor:"1,keyasint"`
	Path string `cbor:"2,keyasint"`
}

// TransferRef names a transfer by its hex ID or a unique prefix of it.
type TransferRef struct {
	ID string `cbor:"1,keyasint"`
}

// TransfersResult answers MethodTransfers.
type TransfersResult struct {
	Transfers []TransferInfo `cbor:"1,keyasint,omitempty"`
}

// ClipboardInfo describes one synced clipboard item (never its content).
type ClipboardInfo struct {
	Direction string `cbor:"1,keyasint"` // DirectionIn (applied) / DirectionOut (sent)
	MIME      string `cbor:"2,keyasint"`
	Size      int    `cbor:"3,keyasint"`
}

// ClipboardParams optionally switches clipboard sync on or off.
type ClipboardParams struct {
	Enabled *bool `cbor:"1,keyasint,omitempty"`
}

// ClipboardStatus answers MethodClipboard.
type ClipboardStatus struct {
	Available bool   `cbor:"1,keyasint"`
	Enabled   bool   `cbor:"2,keyasint"`
	Backend   string `cbor:"3,keyasint,omitempty"`
}
