package turnover

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ErrMoved is returned by operations on a [Conn] that another process now owns.
var ErrMoved = errors.New("turnover: connection moved to another process")

// errPaused reports that a move interrupted an operation. It never leaves the package.
var errPaused = errors.New("turnover: paused")

// TLSInfo describes the TLS session of a connection. It moves with the connection.
type TLSInfo struct {
	Version          uint16
	CipherSuite      uint16
	ServerName       string   `json:",omitempty"`
	Protocol         string   `json:",omitempty"` // negotiated with ALPN
	PeerCertificates [][]byte `json:",omitempty"` // DER, leaf first
}

// A Conn is a connection that can move to another process. It implements
// [net.Conn], and its methods may be called from several goroutines at once.
//
// While a move is under way, Read and Write wait. If the move succeeds they
// return [ErrMoved]; if it fails they carry on as though nothing had happened.
// A Write that returns ErrMoved also returns how many bytes it took: those reach
// the peer, and the rest are the caller's to pass on.
type Conn struct {
	sock net.Conn
	rc   syscall.RawConn

	// mv is held for writing during a move and during Close. Interrupted
	// operations wait on it, holding neither rmu nor wmu.
	mv     sync.RWMutex
	moved  atomic.Bool
	moving atomic.Bool // changes only under dl
	closed bool

	dl       sync.Mutex // guards the deadlines the caller asked for
	readEnd  time.Time
	writeEnd time.Time

	tls *session // nil for a connection without TLS

	// Lock order: turn, rmu, wmu.
	rmu     sync.Mutex
	buf     []byte // backing store of raw
	raw     []byte // records received and not yet decrypted
	plain   []byte // data received and not yet returned by Read
	useless int    // records in a row that carried no data
	rerr    error

	turn    sync.Mutex // keeps concurrent calls of Write apart
	wmu     sync.Mutex
	pending []byte // records protected and not yet sent
	werr    error
}

// Wrap returns a Conn for an established connection without TLS, which it owns
// from then on. The connection must come from package net.
func Wrap(conn net.Conn) (*Conn, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil, errors.New("turnover: connection has no system socket")
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return nil, err
	}
	if err := prepareSocket(rc); err != nil {
		return nil, err
	}
	return &Conn{sock: conn, rc: rc}, nil
}

// TLS returns the connection's TLS session, and false if it has none.
func (c *Conn) TLS() (TLSInfo, bool) {
	if c.tls == nil {
		return TLSInfo{}, false
	}
	return c.tls.TLSInfo, true
}

// NetConn returns the connection underneath, for setting socket options. Reading,
// writing, closing or setting deadlines on it disturbs c, unless the program has
// stopped using c. If c has no TLS and nothing has used it yet, as when it has just
// been received, the program can use the connection underneath in its place.
func (c *Conn) NetConn() net.Conn { return c.sock }

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr { return c.sock.LocalAddr() }

// RemoteAddr returns the remote network address.
func (c *Conn) RemoteAddr() net.Addr { return c.sock.RemoteAddr() }

// SetDeadline sets the read and write deadlines.
func (c *Conn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

// SetReadDeadline sets the deadline of Read. Reading can go on after a timeout.
func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.setDeadline(&c.readEnd, t, c.sock.SetReadDeadline)
}

// SetWriteDeadline sets the deadline of Write. Writing can go on after a
// timeout: bytes that Write counted are sent by the next call.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.setDeadline(&c.writeEnd, t, c.sock.SetWriteDeadline)
}

func (c *Conn) setDeadline(field *time.Time, t time.Time, set func(time.Time) error) error {
	c.dl.Lock()
	defer c.dl.Unlock()
	if c.moved.Load() {
		return ErrMoved
	}
	*field = t
	if c.moving.Load() {
		return nil // resume applies it
	}
	return set(t)
}

// pause interrupts every blocked operation and keeps new ones from blocking.
func (c *Conn) pause() {
	c.dl.Lock()
	defer c.dl.Unlock()
	c.moving.Store(true)
	_ = c.sock.SetDeadline(time.Unix(1, 0)) // fails only on a closed socket, which wakes everyone too
}

func (c *Conn) resume() {
	c.dl.Lock()
	defer c.dl.Unlock()
	c.moving.Store(false)
	_ = c.sock.SetReadDeadline(c.readEnd)
	_ = c.sock.SetWriteDeadline(c.writeEnd)
}

// waitMove returns when no move is under way.
func (c *Conn) waitMove() {
	c.mv.RLock()
	defer c.mv.RUnlock()
}

// interrupted replaces the timeout that pause caused with errPaused.
func (c *Conn) interrupted(err error) error {
	if err != nil && c.moving.Load() && errors.Is(err, os.ErrDeadlineExceeded) {
		return errPaused
	}
	return err
}

func isTimeout(err error) bool {
	return errors.Is(err, errPaused) || errors.Is(err, os.ErrDeadlineExceeded)
}

// Read reads data from the connection.
func (c *Conn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		c.rmu.Lock()
		n, err := c.read(b)
		c.rmu.Unlock()
		if err != errPaused {
			return n, err
		}
		c.waitMove()
	}
}

func (c *Conn) read(b []byte) (int, error) {
	if c.moved.Load() {
		return 0, ErrMoved
	}
	for len(c.plain) == 0 {
		if c.rerr != nil {
			return 0, c.rerr
		}
		if c.tls == nil {
			n, err := c.sock.Read(b)
			return n, c.interrupted(err)
		}
		if err := c.readRecord(); err != nil {
			if !isTimeout(err) {
				c.rerr = err
				var alert alertError
				if errors.As(err, &alert) {
					c.sendAlert(2, byte(alert))
				}
			}
			return 0, err
		}
	}
	n := copy(b, c.plain)
	c.plain = c.plain[n:]
	return n, nil
}

const maxUselessRecords = 16

// readRecord handles one record. It leaves application data in c.plain.
func (c *Conn) readRecord() error {
	if err := c.fill(recordHeaderLen); err != nil {
		return err
	}
	length := int(binary.BigEndian.Uint16(c.raw[3:]))
	if length > maxPlaintext+2048 { // the larger of the TLS 1.2 and 1.3 limits
		return alertError(alertRecordOverflow)
	}
	if err := c.fill(recordHeaderLen + length); err != nil {
		return err
	}
	record := c.raw[:recordHeaderLen+length]
	c.raw = c.raw[len(record):]
	kind, payload, err := c.tls.Read.open(record)
	if err != nil {
		return err
	}

	if kind == recordApplicationData && len(payload) > 0 {
		c.useless = 0
		c.plain = payload
		return nil
	}
	if c.useless++; c.useless > maxUselessRecords {
		return alertError(alertUnexpectedMessage)
	}
	switch kind {
	case recordApplicationData:
		return nil
	case recordAlert:
		return c.handleAlert(payload)
	case recordHandshake:
		return c.handleHandshake(payload)
	}
	return alertError(alertUnexpectedMessage)
}

// fill reads until c.raw holds at least n bytes. What it has read survives a timeout.
func (c *Conn) fill(n int) error {
	for len(c.raw) < n {
		if cap(c.raw) < n {
			if len(c.buf) < n {
				c.buf = make([]byte, max(n, 4096))
			}
			c.raw = c.buf[:copy(c.buf, c.raw)]
		}
		m, err := c.sock.Read(c.raw[len(c.raw):cap(c.raw)])
		c.raw = c.raw[:len(c.raw)+m]
		if err != nil && len(c.raw) < n {
			if err == io.EOF && len(c.raw) > 0 {
				return io.ErrUnexpectedEOF
			}
			return c.interrupted(err)
		}
	}
	return nil
}

func (c *Conn) handleAlert(payload []byte) error {
	if len(payload) != 2 {
		return alertError(alertUnexpectedMessage)
	}
	switch level, alert := payload[0], payload[1]; {
	case alert == alertCloseNotify:
		return io.EOF
	case alert == alertUserCanceled, level == 1 && c.tls.Version < tls.VersionTLS13:
		return nil
	default:
		return &net.OpError{Op: "remote error", Err: tls.AlertError(alert)}
	}
}

// handleHandshake accepts the one message a client may send after the
// handshake: KeyUpdate (RFC 8446, section 4.6.3).
func (c *Conn) handleHandshake(payload []byte) error {
	const keyUpdate = 24
	s := c.tls
	if s.Version < tls.VersionTLS13 || len(payload) != 5 || payload[0] != keyUpdate ||
		payload[1] != 0 || payload[2] != 0 || payload[3] != 1 || payload[4] > 1 {
		return alertError(alertUnexpectedMessage)
	}
	requested := payload[4] == 1
	if err := s.Read.update(s.CipherSuite); err != nil {
		return err
	}
	if !requested {
		return nil
	}

	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.werr != nil {
		return nil // the next Write reports it
	}
	var err error
	c.pending, err = s.Write.seal(c.pending, recordHandshake, []byte{keyUpdate, 0, 0, 1, 0})
	if err == nil {
		err = s.Write.update(s.CipherSuite)
	}
	if err != nil {
		c.werr = err
		return nil
	}
	_ = c.flush() // keeps what it could not send, or sets werr
	return nil
}

// Write writes data to the connection.
func (c *Conn) Write(b []byte) (int, error) {
	c.turn.Lock()
	defer c.turn.Unlock()
	total := 0
	for {
		c.wmu.Lock()
		if c.moved.Load() {
			c.wmu.Unlock()
			if total == len(b) && total > 0 {
				return total, nil // all of b moved with the connection
			}
			return total, ErrMoved
		}
		n, err := c.write(b[total:])
		c.wmu.Unlock()
		total += n
		if err != errPaused {
			return total, err
		}
		c.waitMove()
	}
}

func (c *Conn) write(b []byte) (int, error) {
	if c.werr != nil {
		return 0, c.werr
	}
	if c.tls == nil {
		n, err := c.send(b)
		return n, c.interrupted(err)
	}
	if err := c.flush(); err != nil {
		return 0, err
	}
	n := 0
	for n < len(b) {
		chunk := b[n:min(len(b), n+maxPlaintext)]
		var err error
		if c.pending, err = c.tls.Write.seal(c.pending, recordApplicationData, chunk); err != nil {
			c.werr = err
			return n, err
		}
		n += len(chunk)
		if err := c.flush(); err != nil {
			return n, err
		}
	}
	return n, nil
}

// flush sends c.pending. What a timeout keeps from being sent stays there.
func (c *Conn) flush() error {
	if len(c.pending) == 0 {
		return nil
	}
	n, err := c.send(c.pending)
	c.pending = c.pending[:copy(c.pending, c.pending[n:])]
	if err = c.interrupted(err); err != nil && !isTimeout(err) {
		c.werr = err
	}
	return err
}

// sendPending sends what a move kept from being sent, without waiting for the
// next Write. The caller holds wmu or is the only user of c.
func (c *Conn) sendPending() {
	if len(c.pending) == 0 {
		return
	}
	go func() {
		for {
			var err error
			c.wmu.Lock()
			if !c.moved.Load() && c.werr == nil {
				err = c.flush()
			}
			c.wmu.Unlock()
			if err != errPaused {
				return
			}
			c.waitMove()
		}
	}()
}

// sendAlert tries to send an alert, giving up if a Write is in the way.
func (c *Conn) sendAlert(level, alert byte) {
	if !c.wmu.TryLock() {
		return
	}
	defer c.wmu.Unlock()
	if c.werr != nil {
		return
	}
	var err error
	if c.pending, err = c.tls.Write.seal(c.pending, recordAlert, []byte{level, alert}); err == nil {
		_ = c.flush()
	}
	c.werr = net.ErrClosed // nothing may follow
}

// Close closes the connection, telling a TLS peer first. It does nothing if the
// connection has moved.
func (c *Conn) Close() error {
	c.mv.Lock()
	defer c.mv.Unlock()
	if c.moved.Load() {
		return nil
	}
	if c.tls != nil && !c.closed {
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		c.sendAlert(1, alertCloseNotify)
	}
	c.closed = true
	return c.sock.Close()
}

// A state is what moves with the socket. A process refuses a state whose version
// or fields it does not know, so any change to it needs a new version.
type state struct {
	Version int
	Data    []byte   `json:",omitempty"` // the caller's
	Raw     []byte   `json:",omitempty"`
	Plain   []byte   `json:",omitempty"`
	Pending []byte   `json:",omitempty"`
	EOF     bool     `json:",omitempty"`
	TLS     *session `json:",omitempty"`
}

const stateVersion = 1

// snapshot returns the connection's state. The caller holds rmu and wmu.
func (c *Conn) snapshot(data []byte) (*state, error) {
	if c.closed {
		return nil, net.ErrClosed
	}
	if c.rerr != nil && c.rerr != io.EOF {
		return nil, c.rerr
	}
	if c.werr != nil {
		return nil, c.werr
	}
	return &state{
		Version: stateVersion,
		Data:    data,
		Raw:     c.raw,
		Plain:   c.plain,
		Pending: c.pending,
		EOF:     c.rerr == io.EOF,
		TLS:     c.tls,
	}, nil
}

func (s *state) conn(sock net.Conn) (*Conn, error) {
	c, err := Wrap(sock)
	if err != nil {
		return nil, err
	}
	c.tls, c.raw, c.plain, c.pending = s.TLS, s.Raw, s.Plain, s.Pending
	if s.EOF {
		c.rerr = io.EOF
	}
	c.sendPending()
	return c, nil
}
