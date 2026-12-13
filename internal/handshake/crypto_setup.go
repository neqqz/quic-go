package handshake

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"

	utls "github.com/metacubex/utls"
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/qerr"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
	"github.com/sagernet/quic-go/qlog"
	"github.com/sagernet/quic-go/qlogwriter"
	"github.com/sagernet/quic-go/quicvarint"
)

type quicVersionContextKey struct{}

var QUICVersionContextKey = &quicVersionContextKey{}

const clientSessionStateRevision = 5

// maxClientHelloAccumSize bounds how much Initial-level CRYPTO data
// handleMessage will buffer while waiting for a complete ClientHello to
// verify (see serverRandomBuf). Generous relative to any real ClientHello
// (even a large one with a hybrid post-quantum key share tops out at a few
// KB) — this exists to bound memory against a malformed/hostile declared
// length, not to accommodate legitimately larger messages.
const maxClientHelloAccumSize = 16 << 10

type cryptoSetup struct {
	tlsConf *tls.Config
	conn    tlsQUICConn

	events []Event

	version protocol.Version

	ourParams  *wire.TransportParameters
	peerParams *wire.TransportParameters

	zeroRTTParameters *wire.TransportParameters
	allow0RTT         bool

	rttStats *utils.RTTStats

	qlogger qlogwriter.Recorder
	logger  utils.Logger

	perspective protocol.Perspective

	zeroRTTOpener LongHeaderOpener // only set for the server
	zeroRTTSealer LongHeaderSealer // only set for the client
	// set when the server receives its first 1-RTT packet while holding 0-RTT keys
	first1RTTPacketTime monotime.Time

	initialOpener LongHeaderOpener
	initialSealer LongHeaderSealer

	handshakeOpener LongHeaderOpener
	handshakeSealer LongHeaderSealer

	used0RTT atomic.Bool

	serverRandomPrefix  []byte
	serverRandomMask    []byte
	serverRandomVerify  func(random [32]byte, clientHello []byte) bool
	serverRandomChecked bool
	// serverRandomBuf accumulates Initial-level CRYPTO data across multiple
	// handleMessage calls until a complete ClientHello is available to
	// verify — see handleMessage below. A ClientHello carrying a large
	// key_share (e.g. the hybrid X25519MLKEM768 entry ChromeParrot sends,
	// ~1216 bytes on its own) routinely exceeds what fits in a single QUIC
	// packet, so the crypto stream delivers it across more than one call;
	// GetCryptoData (connection.go's handleCryptoFrame) hands over
	// whatever bytes are available, not a complete handshake message.
	serverRandomBuf []byte

	aead          *updatableAEAD
	has1RTTSealer bool
	has1RTTOpener bool
}

var _ CryptoSetup = &cryptoSetup{}

// NewCryptoSetupClient creates a new crypto setup for the client
// chromeParrot makes the client emit Chrome's TLS ClientHello via uTLS instead of
// crypto/tls. 0-RTT is always off on that path (see newUTLSQUICClient); ordinary
// session resumption works through uTLS's own session cache, keyed by server
// name and remoteAddr.
func NewCryptoSetupClient(
	connID protocol.ConnectionID,
	tp *wire.TransportParameters,
	tlsConf *tls.Config,
	enable0RTT bool,
	remoteAddr string,
	chromeParrot bool,
	utlsID *utls.ClientHelloID,
	clientRandomPrefix []byte,
	clientRandomMask []byte,
	clientRandomPrefixBind func(keyShare []byte) []byte,
	serverRandomPrefix []byte,
	serverRandomMask []byte,
	serverRandomVerify func(random [32]byte, clientHello []byte) bool,
	rttStats *utils.RTTStats,
	qlogger qlogwriter.Recorder,
	logger utils.Logger,
	version protocol.Version,
) (CryptoSetup, error) {
	cs := newCryptoSetup(
		connID,
		tp,
		rttStats,
		qlogger,
		logger,
		protocol.PerspectiveClient,
		version,
	)

	tlsConf = setupConfigForClient(tlsConf)
	cs.tlsConf = tlsConf
	useUTLS := chromeParrot || utlsID != nil
	cs.allow0RTT = enable0RTT && !useUTLS
	cs.serverRandomPrefix = serverRandomPrefix
	cs.serverRandomMask = serverRandomMask
	cs.serverRandomVerify = serverRandomVerify

	// Apply ClientRandomPrefix/Mask by wrapping Rand. The first 32-byte read
	// during the client handshake is the ClientHello.random (true for both
	// crypto/tls and uTLS ApplyPreset on a QUIC connection). Subsequent reads
	// are left untouched so key shares, GREASE seeds, etc. stay random.
	//
	// Mutually exclusive with clientRandomPrefixBind below by construction —
	// the caller (see common/tls's quicConfigWithRandom in the sing-box tree)
	// clears clientRandomPrefix when it's using the bind path instead, so
	// this wrapping — which fires before key_share exists — never fights
	// with the later, key_share-aware overwrite.
	if len(clientRandomPrefix) > 0 {
		base := tlsConf.Rand
		if base == nil {
			base = rand.Reader
		}
		tlsConf.Rand = &clientRandomPrefixReader{
			base:   base,
			prefix: clientRandomPrefix,
			mask:   clientRandomMask,
		}
	}

	if useUTLS {
		var spec *utls.ClientHelloSpec
		if chromeParrot {
			spec = chromeQUICClientHelloSpec(tlsConf.NextProtos)
		} else {
			var err error
			spec, err = genericQUICClientHelloSpec(*utlsID, tlsConf.NextProtos)
			if err != nil {
				return nil, err
			}
		}
		conn, err := newUTLSQUICClient(tlsConf, spec, clientRandomPrefixBind, remoteAddr)
		if err != nil {
			return nil, err
		}
		cs.conn = conn
	} else {
		cs.conn = tls.QUICClient(&tls.QUICConfig{
			TLSConfig:           tlsConf,
			EnableSessionEvents: true,
		})
	}
	cs.conn.SetTransportParameters(cs.ourParams.Marshal(protocol.PerspectiveClient))

	return cs, nil
}

// clientRandomPrefixReader wraps an io.Reader and overwrites the leading bytes
// of the first full 32-byte read according to prefix/mask. This is how we set
// Config.ClientRandomPrefix without forking crypto/tls or depending on
// unexported uTLS fields.
type clientRandomPrefixReader struct {
	base    io.Reader
	prefix  []byte
	mask    []byte
	applied bool
}

func (r *clientRandomPrefixReader) Read(p []byte) (int, error) {
	n, err := r.base.Read(p)
	if err != nil {
		return n, err
	}
	if !r.applied && len(p) == 32 && n == 32 {
		r.applied = true
		applyClientRandomPrefix(p, r.prefix, r.mask)
	}
	return n, nil
}

// applyClientRandomPrefix sets the leading bytes of random according to the
// same mask semantics used by the server-side validation path:
//
//	random[i] = (random[i] & ^mask[i]) | (prefix[i] & mask[i])
//
// A missing mask means all bits (0xff).
func applyClientRandomPrefix(random, prefix, mask []byte) {
	for i := 0; i < len(prefix) && i < len(random); i++ {
		m := byte(0xff)
		if i < len(mask) {
			m = mask[i]
		}
		random[i] = (random[i] & ^m) | (prefix[i] & m)
	}
}

// NewCryptoSetupServer creates a new crypto setup for the server.
// serverRandomPrefix/Mask and serverRandomVerify enforce ClientHello.Random
// checks on the first Initial CRYPTO ClientHello (see handleMessage).
// When serverRandomVerify is set it takes precedence over prefix/mask.
func NewCryptoSetupServer(
	connID protocol.ConnectionID,
	localAddr, remoteAddr net.Addr,
	tp *wire.TransportParameters,
	tlsConf *tls.Config,
	allow0RTT bool,
	serverRandomPrefix []byte,
	serverRandomMask []byte,
	serverRandomVerify func(random [32]byte, clientHello []byte) bool,
	rttStats *utils.RTTStats,
	qlogger qlogwriter.Recorder,
	logger utils.Logger,
	version protocol.Version,
) CryptoSetup {
	cs := newCryptoSetup(
		connID,
		tp,
		rttStats,
		qlogger,
		logger,
		protocol.PerspectiveServer,
		version,
	)
	cs.allow0RTT = allow0RTT
	cs.serverRandomPrefix = serverRandomPrefix
	cs.serverRandomMask = serverRandomMask
	cs.serverRandomVerify = serverRandomVerify

	tlsConf = setupConfigForServer(tlsConf, localAddr, remoteAddr)

	cs.tlsConf = tlsConf
	cs.conn = tls.QUICServer(getQUICConfig(tlsConf, localAddr, remoteAddr))
	return cs
}

func newCryptoSetup(
	connID protocol.ConnectionID,
	tp *wire.TransportParameters,
	rttStats *utils.RTTStats,
	qlogger qlogwriter.Recorder,
	logger utils.Logger,
	perspective protocol.Perspective,
	version protocol.Version,
) *cryptoSetup {
	initialSealer, initialOpener := NewInitialAEAD(connID, perspective, version)
	if qlogger != nil {
		qlogger.RecordEvent(qlog.KeyUpdated{
			Trigger: qlog.KeyUpdateTLS,
			KeyType: encLevelToKeyType(protocol.EncryptionInitial, protocol.PerspectiveClient),
		})
		qlogger.RecordEvent(qlog.KeyUpdated{
			Trigger: qlog.KeyUpdateTLS,
			KeyType: encLevelToKeyType(protocol.EncryptionInitial, protocol.PerspectiveServer),
		})
	}
	return &cryptoSetup{
		initialSealer: initialSealer,
		initialOpener: initialOpener,
		aead:          newUpdatableAEAD(rttStats, qlogger, logger, version),
		events:        make([]Event, 0, 16),
		ourParams:     tp,
		rttStats:      rttStats,
		qlogger:       qlogger,
		logger:        logger,
		perspective:   perspective,
		version:       version,
	}
}

func (h *cryptoSetup) ChangeConnectionID(id protocol.ConnectionID) {
	initialSealer, initialOpener := NewInitialAEAD(id, h.perspective, h.version)
	h.initialSealer = initialSealer
	h.initialOpener = initialOpener
	if h.qlogger != nil {
		h.qlogger.RecordEvent(qlog.KeyUpdated{
			Trigger: qlog.KeyUpdateTLS,
			KeyType: encLevelToKeyType(protocol.EncryptionInitial, protocol.PerspectiveClient),
		})
		h.qlogger.RecordEvent(qlog.KeyUpdated{
			Trigger: qlog.KeyUpdateTLS,
			KeyType: encLevelToKeyType(protocol.EncryptionInitial, protocol.PerspectiveServer),
		})
	}
}

func (h *cryptoSetup) SetLargest1RTTAcked(pn protocol.PacketNumber) error {
	return h.aead.SetLargestAcked(pn)
}

func (h *cryptoSetup) StartHandshake(ctx context.Context) error {
	err := h.conn.Start(context.WithValue(ctx, QUICVersionContextKey, h.version))
	if err != nil {
		return wrapError(err)
	}
	for {
		ev := h.conn.NextEvent()
		if err := h.handleEvent(ev); err != nil {
			return wrapError(err)
		}
		if ev.Kind == tls.QUICNoEvent {
			break
		}
	}
	if h.perspective == protocol.PerspectiveClient {
		if h.zeroRTTSealer != nil && h.zeroRTTParameters != nil {
			h.logger.Debugf("Doing 0-RTT.")
			h.events = append(h.events, Event{Kind: EventRestoredTransportParameters, TransportParameters: h.zeroRTTParameters})
		} else {
			h.logger.Debugf("Not doing 0-RTT. Has sealer: %t, has params: %t", h.zeroRTTSealer != nil, h.zeroRTTParameters != nil)
		}
	}
	return nil
}

// Close closes the crypto setup.
// It aborts the handshake, if it is still running.
func (h *cryptoSetup) Close() error {
	return h.conn.Close()
}

// HandleMessage handles a TLS handshake message.
// It is called by the crypto streams when a new message is available.
func (h *cryptoSetup) HandleMessage(data []byte, encLevel protocol.EncryptionLevel) error {
	if err := h.handleMessage(data, encLevel); err != nil {
		return wrapError(err)
	}
	return nil
}

// ErrClientRandomRejected is returned (wrapped) when the server-side
// ClientHello.Random check (ServerClientRandomPrefix / ServerClientRandomVerify)
// fails, or when the first Initial flight is not a plausible ClientHello.
//
// The connection must then be dropped silently, without a CONNECTION_CLOSE:
// answering a failed check with a rejected handshake tells an unauthenticated
// prober that this UDP port runs a QUIC service with a secret (Hysteria2/TUIC-like),
// whereas silence is indistinguishable from a closed or filtered port.
var ErrClientRandomRejected = errors.New("client random validation failed")

func (h *cryptoSetup) handleMessage(data []byte, encLevel protocol.EncryptionLevel) error {
	if h.perspective == protocol.PerspectiveServer && encLevel == protocol.EncryptionInitial &&
		(h.serverRandomVerify != nil || len(h.serverRandomPrefix) > 0) && !h.serverRandomChecked {
		// Accumulate across calls instead of requiring the whole ClientHello
		// in one shot: a large key_share (ChromeParrot's hybrid
		// X25519MLKEM768 entry alone is ~1216 bytes) routinely pushes the
		// ClientHello past what fits in a single QUIC packet, and
		// GetCryptoData hands over whatever bytes are available — not a
		// complete handshake message — so the first call here often has
		// only a prefix of it. Confirmed by reproducing locally: on an
		// unmodified loopback connection (zero real packet loss) a
		// ChromeParrot ClientHello with this key share still arrives
		// across more than one handleMessage call.
		h.serverRandomBuf = append(h.serverRandomBuf, data...)
		buf := h.serverRandomBuf
		if len(buf) > maxClientHelloAccumSize {
			return fmt.Errorf("%w: ClientHello larger than expected", ErrClientRandomRejected)
		}
		if len(buf) >= 4 {
			if buf[0] != 0x01 {
				return fmt.Errorf("%w: initial CRYPTO data is not a ClientHello", ErrClientRandomRejected)
			}
			declaredLen := int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
			totalLen := 4 + declaredLen
			// Reject early: an oversized declared length would otherwise keep the
			// connection waiting for data that never comes, and a message too short
			// to hold a Random would skip the check and get a visible TLS alert.
			if totalLen > maxClientHelloAccumSize {
				return fmt.Errorf("%w: ClientHello larger than expected", ErrClientRandomRejected)
			}
			if totalLen < 38 {
				return fmt.Errorf("%w: ClientHello too short", ErrClientRandomRejected)
			}
			if len(buf) >= totalLen {
				h.serverRandomChecked = true
				h.serverRandomBuf = nil // no longer needed, don't keep it around
				var random [32]byte
				copy(random[:], buf[6:38])
				if h.serverRandomVerify != nil {
					if !h.serverRandomVerify(random, buf[:totalLen]) {
						return fmt.Errorf("%w: mismatch", ErrClientRandomRejected)
					}
				} else {
					for i, expected := range h.serverRandomPrefix {
						mask := byte(0xff)
						if i < len(h.serverRandomMask) {
							mask = h.serverRandomMask[i]
						}
						if random[i]&mask != expected&mask {
							return fmt.Errorf("%w: mismatch", ErrClientRandomRejected)
						}
					}
				}
			}
			// else: header says there's more to come — fall through to
			// HandleData below as normal and wait for the rest on a later
			// call, same as if this whole block weren't here yet.
		}
		// len(buf) < 4: haven't even got the handshake header yet, same
		// "wait for more" fallthrough.
	}
	if err := h.conn.HandleData(encLevel.ToTLSEncryptionLevel(), data); err != nil {
		return err
	}
	for {
		ev := h.conn.NextEvent()
		if err := h.handleEvent(ev); err != nil {
			return err
		}
		if ev.Kind == tls.QUICNoEvent {
			return nil
		}
	}
}

func (h *cryptoSetup) handleEvent(ev tls.QUICEvent) (err error) {
	switch ev.Kind {
	case tls.QUICNoEvent:
		return nil
	case tls.QUICSetReadSecret:
		h.setReadKey(ev.Level, ev.Suite, ev.Data)
		return nil
	case tls.QUICSetWriteSecret:
		return h.setWriteKey(ev.Level, ev.Suite, ev.Data)
	case tls.QUICTransportParameters:
		return h.handleTransportParameters(ev.Data)
	case tls.QUICTransportParametersRequired:
		h.conn.SetTransportParameters(h.ourParams.Marshal(h.perspective))
		return nil
	case tls.QUICRejectedEarlyData:
		h.rejected0RTT()
		return nil
	case tls.QUICWriteData:
		h.writeRecord(ev.Level, ev.Data)
		return nil
	case tls.QUICHandshakeDone:
		h.handshakeComplete()
		return nil
	case tls.QUICStoreSession:
		if h.perspective == protocol.PerspectiveServer {
			panic("cryptoSetup BUG: unexpected QUICStoreSession event for the server")
		}
		ev.SessionState.Extra = append(
			ev.SessionState.Extra,
			addSessionStateExtraPrefix(h.marshalDataForSessionState(ev.SessionState.EarlyData)),
		)
		return h.conn.StoreSession(ev.SessionState)
	case tls.QUICResumeSession:
		var allowEarlyData bool
		switch h.perspective {
		case protocol.PerspectiveClient:
			// for clients, this event occurs when a session ticket is selected
			allowEarlyData = h.handleDataFromSessionState(
				findSessionStateExtraData(ev.SessionState.Extra),
				ev.SessionState.EarlyData,
			)
		case protocol.PerspectiveServer:
			// for servers, this event occurs when receiving the client's session ticket
			allowEarlyData = h.handleSessionTicket(
				findSessionStateExtraData(ev.SessionState.Extra),
				ev.SessionState.EarlyData,
			)
		}
		if ev.SessionState.EarlyData {
			ev.SessionState.EarlyData = allowEarlyData
		}
		return nil
	case tls.QUICErrorEvent:
		return ev.Err
	default:
		// Unknown events should be ignored.
		// crypto/tls will ensure that this is safe to do.
		// See the discussion following https://github.com/golang/go/issues/68124#issuecomment-2187042510 for details.
		return nil
	}
}

func (h *cryptoSetup) NextEvent() Event {
	if len(h.events) == 0 {
		return Event{Kind: EventNoEvent}
	}
	ev := h.events[0]
	h.events = h.events[1:]
	return ev
}

func (h *cryptoSetup) handleTransportParameters(data []byte) error {
	var tp wire.TransportParameters
	if err := tp.Unmarshal(data, h.perspective.Opposite()); err != nil {
		return err
	}
	h.peerParams = &tp
	h.events = append(h.events, Event{Kind: EventReceivedTransportParameters, TransportParameters: h.peerParams})
	return nil
}

// must be called after receiving the transport parameters
func (h *cryptoSetup) marshalDataForSessionState(earlyData bool) []byte {
	b := make([]byte, 0, 256)
	b = quicvarint.Append(b, clientSessionStateRevision)
	if earlyData {
		// only save the transport parameters for 0-RTT enabled session tickets
		return h.peerParams.MarshalForSessionTicket(b)
	}
	return b
}

func (h *cryptoSetup) handleDataFromSessionState(data []byte, earlyData bool) (allowEarlyData bool) {
	tp, err := decodeDataFromSessionState(data, earlyData)
	if err != nil {
		h.logger.Debugf("Restoring of transport parameters from session ticket failed: %s", err.Error())
		return
	}
	// The session ticket might have been saved from a connection that allowed 0-RTT,
	// and therefore contain transport parameters.
	// Only use them if 0-RTT is actually used on the new connection.
	if tp != nil && h.allow0RTT {
		h.zeroRTTParameters = tp
		return true
	}
	return false
}

func decodeDataFromSessionState(b []byte, earlyData bool) (*wire.TransportParameters, error) {
	ver, l, err := quicvarint.Parse(b)
	if err != nil {
		return nil, err
	}
	b = b[l:]
	if ver != clientSessionStateRevision {
		return nil, fmt.Errorf("mismatching version. Got %d, expected %d", ver, clientSessionStateRevision)
	}
	if !earlyData {
		return nil, nil
	}
	var tp wire.TransportParameters
	if err := tp.UnmarshalFromSessionTicket(b); err != nil {
		return nil, err
	}
	return &tp, nil
}

func (h *cryptoSetup) getDataForSessionTicket() []byte {
	return (&sessionTicket{
		Version:    h.version,
		Parameters: h.ourParams,
	}).Marshal()
}

// GetSessionTicket generates a new session ticket.
// Due to limitations in crypto/tls, it's only possible to generate a single session ticket per connection.
// It is only valid for the server.
func (h *cryptoSetup) GetSessionTicket() ([]byte, error) {
	if err := h.conn.SendSessionTicket(tls.QUICSessionTicketOptions{
		EarlyData: h.allow0RTT,
		Extra:     [][]byte{addSessionStateExtraPrefix(h.getDataForSessionTicket())},
	}); err != nil {
		return nil, err
	}
	// If session tickets are disabled, NextEvent will immediately return QUICNoEvent,
	// and we will return a nil ticket.
	var ticket []byte
	for {
		ev := h.conn.NextEvent()
		if ev.Kind == tls.QUICNoEvent {
			break
		}
		if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelApplication {
			if ticket != nil {
				h.logger.Errorf("unexpected multiple session tickets")
				continue
			}
			ticket = ev.Data
		} else {
			h.logger.Errorf("unexpected event: %v", ev.Kind)
		}
	}
	return ticket, nil
}

// handleSessionTicket is called for the server when receiving the client's session ticket.
// It reads parameters from the session ticket and checks whether to accept 0-RTT if the session ticket enabled 0-RTT.
// Note that the fact that the session ticket allows 0-RTT doesn't mean that the actual TLS handshake enables 0-RTT:
// A client may use a 0-RTT enabled session to resume a TLS session without using 0-RTT.
func (h *cryptoSetup) handleSessionTicket(data []byte, using0RTT bool) (allowEarlyData bool) {
	var t sessionTicket
	if err := t.Unmarshal(data); err != nil {
		h.logger.Debugf("Unmarshalling session ticket failed: %s", err.Error())
		return false
	}
	if !using0RTT {
		return false
	}
	// Session tickets are specific to the QUIC version of the connection that issued them.
	if t.Version != h.version {
		h.logger.Debugf("Session ticket was issued for %s. Rejecting 0-RTT.", t.Version)
		return false
	}
	valid := h.ourParams.ValidFor0RTT(t.Parameters)
	if !valid {
		h.logger.Debugf("Transport parameters changed. Rejecting 0-RTT.")
		return false
	}
	if !h.allow0RTT {
		h.logger.Debugf("0-RTT not allowed. Rejecting 0-RTT.")
		return false
	}
	return true
}

// rejected0RTT is called for the client when the server rejects 0-RTT.
func (h *cryptoSetup) rejected0RTT() {
	h.logger.Debugf("0-RTT was rejected. Dropping 0-RTT keys.")

	had0RTTKeys := h.zeroRTTSealer != nil
	h.zeroRTTSealer = nil

	if had0RTTKeys {
		h.events = append(h.events, Event{Kind: EventDiscard0RTTKeys})
	}
}

func (h *cryptoSetup) setReadKey(el tls.QUICEncryptionLevel, suiteID uint16, trafficSecret []byte) {
	suite := getCipherSuite(suiteID)
	var ev EventKind
	//nolint:exhaustive // The TLS stack doesn't export Initial keys.
	switch el {
	case tls.QUICEncryptionLevelEarly:
		ev = EventReceived0RTTReadKeys
		if h.perspective == protocol.PerspectiveClient {
			panic("Received 0-RTT read key for the client")
		}
		h.zeroRTTOpener = newLongHeaderOpener(
			createAEAD(suite, trafficSecret, h.version),
			newHeaderProtector(suite, trafficSecret, true, h.version),
		)
		h.used0RTT.Store(true)
		if h.logger.Debug() {
			h.logger.Debugf("Installed 0-RTT Read keys (using %s)", tls.CipherSuiteName(suite.ID))
		}
	case tls.QUICEncryptionLevelHandshake:
		ev = EventReceivedHandshakeReadKeys
		h.handshakeOpener = newLongHeaderOpener(
			createAEAD(suite, trafficSecret, h.version),
			newHeaderProtector(suite, trafficSecret, true, h.version),
		)
		if h.logger.Debug() {
			h.logger.Debugf("Installed Handshake Read keys (using %s)", tls.CipherSuiteName(suite.ID))
		}
	case tls.QUICEncryptionLevelApplication:
		ev = EventReceived1RTTReadKeys
		h.aead.SetReadKey(suite, trafficSecret)
		h.has1RTTOpener = true
		if h.logger.Debug() {
			h.logger.Debugf("Installed 1-RTT Read keys (using %s)", tls.CipherSuiteName(suite.ID))
		}
	default:
		panic("unexpected read encryption level")
	}
	h.events = append(h.events, Event{Kind: ev})
	if h.qlogger != nil {
		h.qlogger.RecordEvent(qlog.KeyUpdated{
			Trigger: qlog.KeyUpdateTLS,
			KeyType: encLevelToKeyType(protocol.FromTLSEncryptionLevel(el), h.perspective.Opposite()),
		})
	}
}

func (h *cryptoSetup) setWriteKey(el tls.QUICEncryptionLevel, suiteID uint16, trafficSecret []byte) error {
	suite := getCipherSuite(suiteID)
	//nolint:exhaustive // The TLS stack doesn't export Initial keys.
	switch el {
	case tls.QUICEncryptionLevelEarly:
		if h.perspective == protocol.PerspectiveServer {
			panic("Received 0-RTT write key for the server")
		}
		h.zeroRTTSealer = newLongHeaderSealer(
			createAEAD(suite, trafficSecret, h.version),
			newHeaderProtector(suite, trafficSecret, true, h.version),
		)
		if h.logger.Debug() {
			h.logger.Debugf("Installed 0-RTT Write keys (using %s)", tls.CipherSuiteName(suite.ID))
		}
		if h.qlogger != nil {
			h.qlogger.RecordEvent(qlog.KeyUpdated{
				Trigger: qlog.KeyUpdateTLS,
				KeyType: encLevelToKeyType(protocol.Encryption0RTT, h.perspective),
			})
		}
		// don't set used0RTT here. 0-RTT might still get rejected.
		return nil
	case tls.QUICEncryptionLevelHandshake:
		h.handshakeSealer = newLongHeaderSealer(
			createAEAD(suite, trafficSecret, h.version),
			newHeaderProtector(suite, trafficSecret, true, h.version),
		)
		if h.logger.Debug() {
			h.logger.Debugf("Installed Handshake Write keys (using %s)", tls.CipherSuiteName(suite.ID))
		}
	case tls.QUICEncryptionLevelApplication:
		h.aead.SetWriteKey(suite, trafficSecret)
		h.has1RTTSealer = true
		if h.logger.Debug() {
			h.logger.Debugf("Installed 1-RTT Write keys (using %s)", tls.CipherSuiteName(suite.ID))
		}
		if h.zeroRTTSealer != nil {
			// Once we receive handshake keys, we know that 0-RTT was not rejected.
			// The server must not reduce any of the limits it used for 0-RTT.
			if !h.peerParams.ValidForUpdate(h.zeroRTTParameters) {
				return &qerr.TransportError{
					ErrorCode:    qerr.ProtocolViolation,
					ErrorMessage: "server sent reduced limits after accepting 0-RTT data",
				}
			}
			h.used0RTT.Store(true)
			h.zeroRTTSealer = nil
			h.logger.Debugf("Dropping 0-RTT keys.")
			if h.qlogger != nil {
				h.qlogger.RecordEvent(qlog.KeyDiscarded{KeyType: qlog.KeyTypeClient0RTT})
			}
		}
	default:
		panic("unexpected write encryption level")
	}
	if h.qlogger != nil {
		h.qlogger.RecordEvent(qlog.KeyUpdated{
			Trigger: qlog.KeyUpdateTLS,
			KeyType: encLevelToKeyType(protocol.FromTLSEncryptionLevel(el), h.perspective),
		})
	}
	return nil
}

// writeRecord is called when TLS writes data
func (h *cryptoSetup) writeRecord(encLevel tls.QUICEncryptionLevel, p []byte) {
	//nolint:exhaustive // handshake records can only be written for Initial and Handshake.
	switch encLevel {
	case tls.QUICEncryptionLevelInitial:
		h.events = append(h.events, Event{Kind: EventWriteInitialData, Data: p})
	case tls.QUICEncryptionLevelHandshake:
		h.events = append(h.events, Event{Kind: EventWriteHandshakeData, Data: p})
	case tls.QUICEncryptionLevelApplication:
		panic("unexpected write")
	default:
		panic(fmt.Sprintf("unexpected write encryption level: %s", encLevel))
	}
}

func (h *cryptoSetup) DiscardInitialKeys() {
	dropped := h.initialOpener != nil
	h.initialOpener = nil
	h.initialSealer = nil
	if dropped {
		h.logger.Debugf("Dropping Initial keys.")
		if h.qlogger != nil {
			h.qlogger.RecordEvent(qlog.KeyDiscarded{KeyType: qlog.KeyTypeClientInitial})
			h.qlogger.RecordEvent(qlog.KeyDiscarded{KeyType: qlog.KeyTypeServerInitial})
		}
	}
}

func (h *cryptoSetup) handshakeComplete() {
	h.events = append(h.events, Event{Kind: EventHandshakeComplete})
}

func (h *cryptoSetup) SetHandshakeConfirmed() {
	h.aead.SetHandshakeConfirmed()
	// drop Handshake keys
	var dropped bool
	if h.handshakeOpener != nil {
		h.handshakeOpener = nil
		h.handshakeSealer = nil
		dropped = true
	}
	if dropped {
		h.logger.Debugf("Dropping Handshake keys.")
		if h.qlogger != nil {
			h.qlogger.RecordEvent(qlog.KeyDiscarded{KeyType: qlog.KeyTypeClientHandshake})
			h.qlogger.RecordEvent(qlog.KeyDiscarded{KeyType: qlog.KeyTypeServerHandshake})
		}
	}
}

func (h *cryptoSetup) GetInitialSealer() (LongHeaderSealer, error) {
	if h.initialSealer == nil {
		return nil, ErrKeysDropped
	}
	return h.initialSealer, nil
}

func (h *cryptoSetup) Get0RTTSealer() (LongHeaderSealer, error) {
	if h.zeroRTTSealer == nil {
		return nil, ErrKeysDropped
	}
	return h.zeroRTTSealer, nil
}

func (h *cryptoSetup) GetHandshakeSealer() (LongHeaderSealer, error) {
	if h.handshakeSealer == nil {
		if h.initialSealer == nil {
			return nil, ErrKeysDropped
		}
		return nil, ErrKeysNotYetAvailable
	}
	return h.handshakeSealer, nil
}

func (h *cryptoSetup) Get1RTTSealer() (ShortHeaderSealer, error) {
	if !h.has1RTTSealer {
		return nil, ErrKeysNotYetAvailable
	}
	return h.aead, nil
}

func (h *cryptoSetup) GetInitialOpener() (LongHeaderOpener, error) {
	if h.initialOpener == nil {
		return nil, ErrKeysDropped
	}
	return h.initialOpener, nil
}

func (h *cryptoSetup) Get0RTTOpener() (LongHeaderOpener, error) {
	h.maybeDrop0RTTKeys()
	if h.zeroRTTOpener == nil {
		if h.initialOpener != nil {
			return nil, ErrKeysNotYetAvailable
		}
		// if the initial opener is also not available, the keys were already dropped
		return nil, ErrKeysDropped
	}
	return h.zeroRTTOpener, nil
}

func (h *cryptoSetup) GetHandshakeOpener() (LongHeaderOpener, error) {
	if h.handshakeOpener == nil {
		if h.initialOpener != nil {
			return nil, ErrKeysNotYetAvailable
		}
		// if the initial opener is also not available, the keys were already dropped
		return nil, ErrKeysDropped
	}
	return h.handshakeOpener, nil
}

func (h *cryptoSetup) Get1RTTOpener() (ShortHeaderOpener, error) {
	if !h.has1RTTOpener {
		return nil, ErrKeysNotYetAvailable
	}
	if h.zeroRTTOpener != nil && h.first1RTTPacketTime.IsZero() {
		h.first1RTTPacketTime = monotime.Now()
	}
	h.maybeDrop0RTTKeys()
	return h.aead, nil
}

// After receiving a 1-RTT packet, servers MUST discard 0-RTT keys within a short time.
// The RECOMMENDED time period is three times the PTO.
func (h *cryptoSetup) maybeDrop0RTTKeys() {
	if h.zeroRTTOpener == nil || h.first1RTTPacketTime.IsZero() {
		return
	}
	if monotime.Since(h.first1RTTPacketTime) <= 3*h.rttStats.PTO(true) {
		return
	}
	h.zeroRTTOpener = nil
	h.logger.Debugf("Dropping 0-RTT keys.")
	if h.qlogger != nil {
		h.qlogger.RecordEvent(qlog.KeyDiscarded{KeyType: qlog.KeyTypeClient0RTT})
	}
}

func (h *cryptoSetup) ConnectionState() ConnectionState {
	return ConnectionState{
		ConnectionState: h.conn.ConnectionState(),
		Used0RTT:        h.used0RTT.Load(),
	}
}

func wrapError(err error) error {
	// Keep the sentinel intact: Conn.setCloseError recognises it and drops the
	// connection without any CONNECTION_CLOSE. Converting it into a
	// TransportError here (as for every other error) would both lose the
	// errors.Is link and put the reason string on the wire in cleartext.
	if errors.Is(err, ErrClientRandomRejected) {
		return err
	}
	if alertErr, ok := errors.AsType[tls.AlertError](err); ok {
		return qerr.NewLocalCryptoError(uint8(alertErr), err)
	}
	if transportErr, ok := errors.AsType[*qerr.TransportError](err); ok {
		return transportErr
	}
	return &qerr.TransportError{ErrorCode: qerr.InternalError, ErrorMessage: err.Error()}
}

func encLevelToKeyType(encLevel protocol.EncryptionLevel, pers protocol.Perspective) qlog.KeyType {
	if pers == protocol.PerspectiveServer {
		switch encLevel {
		case protocol.EncryptionInitial:
			return qlog.KeyTypeServerInitial
		case protocol.EncryptionHandshake:
			return qlog.KeyTypeServerHandshake
		case protocol.Encryption0RTT:
			return qlog.KeyTypeServer0RTT
		case protocol.Encryption1RTT:
			return qlog.KeyTypeServer1RTT
		default:
			return ""
		}
	}
	switch encLevel {
	case protocol.EncryptionInitial:
		return qlog.KeyTypeClientInitial
	case protocol.EncryptionHandshake:
		return qlog.KeyTypeClientHandshake
	case protocol.Encryption0RTT:
		return qlog.KeyTypeClient0RTT
	case protocol.Encryption1RTT:
		return qlog.KeyTypeClient1RTT
	default:
		return ""
	}
}
