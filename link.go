package turnover

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// linkEnv tells a process started by Start which inherited handle is its link.
const linkEnv = "TURNOVER_LINK"

// ErrNoLink is returned by [Parent] in a process that Start did not start.
var ErrNoLink = errors.New("turnover: not started by turnover.Start")

// A RefusedError says why the receiving process did not take a connection. The
// sending process still owns it, and the link still works.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "turnover: connection refused: " + e.Reason }

// A move goes through these messages, each one byte of kind, a four-byte length
// and a body:
//
//	receiver  ask     its process ID; it is ready for a connection
//	sender    offer   the socket and its state; the sender has stopped using both
//	receiver  accept  it can take the connection, or refuse and the reason
//	sender    commit  the receiver owns the connection from here
//
// The sender gives the connection up only by sending commit, and the receiver
// touches it only after receiving commit. If the link breaks in between, the
// sender carries on and the receiver drops its copy, so two processes never
// use one connection.
//
// A listener moves the same way, offered as msgListener. The sender goes on
// accepting until it has sent commit. Then it closes its socket and says closed.
const (
	msgAsk      = 'a'
	msgOffer    = 'o'
	msgListener = 'l'
	msgAccept   = 'y'
	msgRefuse   = 'n'
	msgCommit   = 'c'
	msgClosed   = 'd'
	msgEnd      = 'e' // no more will come; the link is being closed

	messageHeaderLen = 5
	maxMessage       = 64 << 20
)

type stream interface {
	io.ReadWriteCloser
	SetDeadline(t time.Time) error
}

// A Link carries connections and listeners from one process to another on the same machine.
//
// Everything on a link is trusted: it carries live TLS keys. [Start] makes a
// link that no other process can reach.
type Link struct {
	mu      sync.Mutex
	s       stream
	timeout time.Duration // how long a connection may stay paused
	peer    uint32        // process ID of the receiver, once it has asked
	asked   bool          // the receiver is waiting for an offer
	err     error         // set once the link is unusable
}

func newLink(s stream) *Link { return &Link{s: s, timeout: 10 * time.Second} }

// NewLink returns a link over a Unix domain socket, for processes that did not
// start each other. It works on Windows too. Only the two processes may be able
// to reach the socket, so keep it in a directory private to their user.
func NewLink(conn *net.UnixConn) *Link { return newLink(conn) }

// Close closes the link. Connections that have not moved are not affected.
func (l *Link) Close() error {
	// Windows sometimes does not tell a process that the other end of a Unix
	// domain socket has closed, so say it. A call that is still using the link
	// is not waited for; closing the link interrupts it.
	if l.mu.TryLock() {
		if l.err == nil && l.s.SetDeadline(time.Now().Add(time.Second)) == nil {
			_ = l.write(msgEnd, nil)
		}
		l.mu.Unlock()
	}
	return l.s.Close()
}

// fail makes the link unusable, so that the other process cannot be left
// waiting for the rest of a move.
func (l *Link) fail(err error) error {
	if l.err == nil {
		l.err = err
		_ = l.s.Close()
	}
	return err
}

// Send moves c, with data that the other process needs to carry on serving it,
// to the process that calls [Link.Receive].
//
// It first waits for that process to be ready, for as long as ctx allows and
// without disturbing c. Then it pauses c and moves it, which ctx does not
// interrupt. If Send returns an error, c has not moved and works as before.
func (l *Link) Send(ctx context.Context, c *Conn, data []byte) error {
	return l.SendFunc(ctx, c, func() ([]byte, error) { return data, nil })
}

// SendFunc is like [Link.Send], but gets the data by calling a function once the
// other process is ready. The function can bring its own use of c to a stop, so
// that the data is exact. The other process waits meanwhile. If the function
// returns an error, c does not move and SendFunc returns that error.
func (l *Link) SendFunc(ctx context.Context, c *Conn, data func() ([]byte, error)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.awaitAsk(ctx); err != nil {
		return err
	}
	extra, err := data()
	if err != nil {
		return err
	}

	c.mv.Lock()
	defer c.mv.Unlock()
	if c.moved.Load() {
		return ErrMoved
	}
	c.pause()
	c.rmu.Lock()
	defer c.rmu.Unlock()
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := l.offer(c, extra); err != nil {
		c.resume()
		c.sendPending()
		return err
	}
	c.moved.Store(true)
	if c.tls != nil {
		c.tls.Read.wipe()
		c.tls.Write.wipe()
	}
	_ = c.sock.Close() // the receiver's socket keeps the connection open
	return nil
}

// awaitAsk waits until the other process is ready for an offer.
func (l *Link) awaitAsk(ctx context.Context) error {
	if l.err != nil {
		return l.err
	}
	if l.asked {
		return nil
	}
	kind, body, _, err := l.next(ctx)
	if err != nil {
		return err
	}
	if kind != msgAsk || len(body) != 4 {
		return l.fail(errUnexpected)
	}
	l.peer, l.asked = binary.BigEndian.Uint32(body), true
	return nil
}

var errUnexpected = errors.New("turnover: unexpected message on the link")

// offer moves c, which the caller has paused. After an error c has not moved.
func (l *Link) offer(c *Conn, data []byte) error {
	st, err := c.snapshot(data)
	if err != nil {
		return err
	}
	body, err := json.Marshal(st)
	if err != nil {
		return err
	}
	defer clear(body)
	return l.handOver(msgOffer, c.rc, body)
}

// handOver runs the sender's side of a move, from the offer to the commit.
func (l *Link) handOver(kind byte, rc syscall.RawConn, body []byte) error {
	if len(body) > maxMessage {
		return errors.New("turnover: state is too large")
	}
	if err := l.s.SetDeadline(time.Now().Add(l.timeout)); err != nil {
		return l.fail(err)
	}
	l.asked = false
	if err := l.writeOffer(kind, rc, body); err != nil {
		return l.fail(err)
	}
	answer, reason, _, err := l.read()
	if err != nil {
		return l.fail(noEOF(err))
	}
	switch answer {
	case msgAccept:
	case msgRefuse:
		return &RefusedError{string(reason)}
	default:
		return l.fail(errUnexpected)
	}
	if err := l.write(msgCommit, nil); err != nil {
		return l.fail(err)
	}
	return nil
}

// Receive waits for the next connection and returns it with the data that was
// sent along. It returns [io.EOF] once the other process has closed the link.
//
// If check is not nil, Receive calls it with that data before taking the
// connection. An error from check leaves the connection with the sender, as does
// a state this version of the package cannot read; Receive then returns a
// [RefusedError] and may be called again. The peer is kept waiting while check
// runs.
func (l *Link) Receive(ctx context.Context, check func(data []byte) error) (*Conn, []byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var st *state
	sock, err := l.take(ctx, msgOffer, func(body []byte) (err error) {
		if st, err = parseState(body); err == nil && check != nil {
			err = check(st.Data)
		}
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	defer sock.discard()
	conn, err := sock.open()
	if err != nil {
		return nil, nil, fmt.Errorf("turnover: open received socket: %w", err)
	}
	c, err := st.conn(conn)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return c, st.Data, nil
}

// SendListener moves a listening socket, with data, to the process that calls
// [Link.ReceiveListener]. Clients can connect all the while: whoever ln has not
// accepted yet is accepted by the other process.
//
// It waits like [Link.Send] does. If it succeeds, ln is closed, so an Accept
// that is waiting returns [net.ErrClosed]. What ln accepted before stays with
// this process. If SendListener returns an error, ln works as before.
func (l *Link) SendListener(ctx context.Context, ln *net.TCPListener, data []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.awaitAsk(ctx); err != nil {
		return err
	}
	rc, err := ln.SyscallConn()
	if err != nil {
		return err
	}
	if err := l.handOver(msgListener, rc, data); err != nil {
		return err
	}
	_ = ln.Close() // the receiver's socket keeps the port open
	if err := l.write(msgClosed, nil); err != nil {
		_ = l.fail(err) // the receiver has the listener all the same
	}
	return nil
}

// ReceiveListener waits for the next listener and returns it with the data that
// was sent along. The two processes have to agree on the order in which they
// send and receive listeners and connections: one that is offered while the
// receiver waits for the other is refused, and stays where it is.
func (l *Link) ReceiveListener(ctx context.Context) (*net.TCPListener, []byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var data []byte
	sock, err := l.take(ctx, msgListener, func(body []byte) error {
		data = bytes.Clone(body)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	defer sock.discard()
	// On Windows the socket can be opened only when the sender no longer uses
	// it. If the link breaks here the sender is gone, which will do as well.
	kind, _, extra, err := l.read()
	extra.discard()
	if err != nil {
		_ = l.fail(err)
	} else if kind != msgClosed {
		return nil, nil, l.fail(errUnexpected)
	}
	ln, err := sock.openListener()
	if err != nil {
		return nil, nil, fmt.Errorf("turnover: open received socket: %w", err)
	}
	return ln, data, nil
}

// take runs the receiver's side of a move, from asking to the commit. An error
// from check refuses the offer.
func (l *Link) take(ctx context.Context, want byte, check func(body []byte) error) (*socket, error) {
	if l.err != nil {
		return nil, l.err
	}
	if !l.asked {
		if err := l.s.SetDeadline(time.Now().Add(l.timeout)); err != nil {
			return nil, l.fail(err)
		}
		if err := l.write(msgAsk, binary.BigEndian.AppendUint32(nil, uint32(os.Getpid()))); err != nil {
			if isDisconnect(err) {
				err = io.EOF
			}
			return nil, l.fail(err)
		}
		l.asked = true
	}
	kind, body, sock, err := l.next(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	taken := false
	defer func() {
		if !taken {
			sock.discard()
		}
	}()
	l.asked = false
	switch {
	case kind == want:
		err = check(body)
	case kind == msgOffer:
		err = errors.New("a connection was sent where a listener was expected")
	case kind == msgListener:
		err = errors.New("a listener was sent where a connection was expected")
	default:
		return nil, l.fail(errUnexpected)
	}
	if err := l.s.SetDeadline(time.Now().Add(l.timeout)); err != nil {
		return nil, l.fail(err)
	}
	if err != nil {
		reason := err.Error()
		if err := l.write(msgRefuse, []byte(reason[:min(len(reason), 1024)])); err != nil {
			return nil, l.fail(err)
		}
		return nil, &RefusedError{reason}
	}
	if err := l.write(msgAccept, nil); err != nil {
		return nil, l.fail(err)
	}
	// The sender commits or breaks the link. Giving up first could lose what
	// is already committed, so there is no deadline.
	if err := l.s.SetDeadline(time.Time{}); err != nil {
		return nil, l.fail(err)
	}
	kind, _, extra, err := l.read()
	extra.discard()
	if err != nil {
		return nil, l.fail(noEOF(err))
	}
	if kind != msgCommit {
		return nil, l.fail(errUnexpected)
	}
	taken = true
	return sock, nil
}

func parseState(body []byte) (*state, error) {
	var version struct{ Version int }
	if err := json.Unmarshal(body, &version); err != nil {
		return nil, err
	}
	if version.Version != stateVersion {
		return nil, fmt.Errorf("state version %d is not supported", version.Version)
	}
	st := new(state)
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(st); err != nil {
		return nil, err
	}
	if st.TLS != nil {
		if err := st.TLS.init(); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// next waits for the start of a message for as long as ctx allows. Giving up
// while waiting leaves the link usable.
func (l *Link) next(ctx context.Context) (kind byte, body []byte, sock *socket, err error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, nil, err
	}
	if err := l.s.SetDeadline(time.Time{}); err != nil {
		return 0, nil, nil, l.fail(err)
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = l.s.SetDeadline(time.Unix(1, 0))
		close(stopped)
	})
	header, sock, err := l.readHeader()
	if !stop() {
		<-stopped // so that it cannot undo the deadline set below
	}
	if err != nil {
		if len(header) == 0 && errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, nil, nil, context.Cause(ctx)
		}
		if len(header) == 0 && (errors.Is(err, io.EOF) || isDisconnect(err)) {
			err = io.EOF
		}
		sock.discard()
		return 0, nil, nil, l.fail(err)
	}
	if err := l.s.SetDeadline(time.Now().Add(l.timeout)); err != nil {
		sock.discard()
		return 0, nil, nil, l.fail(err)
	}
	kind, body, err = l.readBody(header)
	if err == nil && kind == msgEnd {
		err = io.EOF
	}
	if err != nil {
		sock.discard()
		return 0, nil, nil, l.fail(err)
	}
	return kind, body, sock, nil
}

func (l *Link) read() (kind byte, body []byte, sock *socket, err error) {
	header, sock, err := l.readHeader()
	if err == nil {
		kind, body, err = l.readBody(header)
	}
	return kind, body, sock, err
}

func (l *Link) readBody(header []byte) (byte, []byte, error) {
	length := binary.BigEndian.Uint32(header[1:])
	if length > maxMessage {
		return 0, nil, errors.New("turnover: message on the link is too large")
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(l.s, body); err != nil {
		return 0, nil, noEOF(err)
	}
	return header[0], body, nil
}

func message(kind byte, body []byte) []byte {
	m := append(make([]byte, 0, messageHeaderLen+len(body)), kind)
	m = binary.BigEndian.AppendUint32(m, uint32(len(body)))
	return append(m, body...)
}

func (l *Link) write(kind byte, body []byte) error {
	_, err := writeAll(l.s, message(kind, body))
	return err
}

// writeAll writes b to w. It ignores an error from a write that took all of b:
// on Solaris, Go returns whatever error number a successful call left behind.
func writeAll(w io.Writer, b []byte) (int, error) {
	n, err := w.Write(b)
	if n == len(b) && n > 0 {
		err = nil
	}
	return n, err
}

func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
