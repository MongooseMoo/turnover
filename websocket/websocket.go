//go:build !js

// Package websocket moves live WebSocket connections between processes.
//
// It adds moving to [github.com/coder/websocket], which does the WebSocket
// protocol. [Accept] takes the place of that package's Accept, on an HTTP server
// whose connections are of type [turnover.Conn]:
//
//	// The old process
//	conn, err := websocket.Accept(w, r, options)
//	...
//	err = conn.Send(ctx, link, func(state []byte) ([]byte, error) {
//		return json.Marshal(session{WebSocket: state, User: user})
//	})
//
//	// The new process
//	sock, data, err := link.Receive(ctx, nil)
//	... // unmarshal data into s
//	conn, err := websocket.Resume(sock, s.WebSocket, options)
//
// A message that has not been read completely moves whole, and the new process
// reads it. A message that has been partly sent is finished by the new process.
// Compression carries on, with or without context takeover.
package websocket

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/coder/websocket"

	"github.com/MongooseMoo/turnover"
)

// windowSize is how far back a compressed message can refer (RFC 7692).
const windowSize = 32 << 10

// A Conn is the server's side of a WebSocket connection that can move to another
// process. All methods may be called concurrently.
//
// While a move is under way, Read and Write wait. If the move succeeds, Read
// returns [turnover.ErrMoved]. Write returns nil if its message moved with the
// connection, and turnover.ErrMoved if none of the message was sent.
type Conn struct {
	ws          *websocket.Conn
	f           *frames
	subprotocol string
	extensions  string // as sent to the client

	own     sync.Mutex // held during a move
	closing bool       // guarded by own

	enc sync.Mutex // held while a message is being encoded, never while waiting for the client

	rmu    sync.Mutex
	window []byte // the end of the compressed messages read so far; guarded by f.mu
}

// Accept accepts a WebSocket handshake like [websocket.Accept]. The connections
// of the HTTP server must be of type *[turnover.Conn].
func Accept(w http.ResponseWriter, r *http.Request, opts *websocket.AcceptOptions) (*Conn, error) {
	h := &hijack{ResponseWriter: w}
	ws, err := websocket.Accept(h, r, opts)
	if err != nil {
		return nil, err
	}
	return newConn(ws, h.f, w.Header()), nil
}

func newConn(ws *websocket.Conn, f *frames, reply http.Header) *Conn {
	return &Conn{ws: ws, f: f, subprotocol: ws.Subprotocol(), extensions: reply.Get("Sec-WebSocket-Extensions")}
}

// hijack puts frames between the HTTP server's connection and the WebSocket package.
type hijack struct {
	http.ResponseWriter
	f *frames
}

func (h *hijack) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(h.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	sock, ok := conn.(*turnover.Conn)
	if !ok {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("the HTTP server's connection is a %T, not a *turnover.Conn", conn)
	}
	early, _ := rw.Reader.Peek(rw.Reader.Buffered())
	h.f = newFrames(sock, bytes.Clone(early))
	return h.f.hijacked()
}

// Subprotocol returns the negotiated subprotocol, or an empty string.
func (c *Conn) Subprotocol() string { return c.subprotocol }

// SetReadLimit sets the largest message that Read accepts, as
// [websocket.Conn.SetReadLimit] does. The limit does not move with the connection.
func (c *Conn) SetReadLimit(n int64) { c.ws.SetReadLimit(n) }

// Read reads one message. As in [websocket.Conn.Read], the connection is closed
// if ctx ends first.
func (c *Conn) Read(ctx context.Context) (websocket.MessageType, []byte, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	kind, p, err := c.ws.Read(ctx)

	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if c.f.waitMove() {
		return 0, nil, turnover.ErrMoved // with the message, if there is one
	}
	if err != nil {
		return 0, nil, err
	}
	if c.f.endMessage() && c.keepsWindow() {
		if len(p) >= windowSize {
			c.window = append(c.window[:0], p[len(p)-windowSize:]...)
		} else {
			if extra := len(c.window) + len(p) - windowSize; extra > 0 {
				c.window = c.window[:copy(c.window, c.window[extra:])]
			}
			c.window = append(c.window, p...)
		}
	}
	return kind, p, nil
}

// keepsWindow reports whether the client's messages may refer to earlier ones.
func (c *Conn) keepsWindow() bool {
	return c.extensions != "" && !strings.Contains(c.extensions, "client_no_context_takeover")
}

// Write writes one message. As in [websocket.Conn.Write], the connection is
// closed if ctx ends first.
func (c *Conn) Write(ctx context.Context, kind websocket.MessageType, p []byte) error {
	end, err := c.encode(ctx, kind, p)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.f.Close() })
	defer stop()
	if err := c.f.waitSent(end); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return fmt.Errorf("failed to write message: %w", err)
	}
	return nil
}

// encode queues a message and returns the position in the output where it ends.
func (c *Conn) encode(ctx context.Context, kind websocket.MessageType, p []byte) (uint64, error) {
	c.enc.Lock()
	defer c.enc.Unlock()
	if c.f.hasMoved() {
		return 0, turnover.ErrMoved
	}
	c.f.setEncoding(true)
	err := c.ws.Write(ctx, kind, p)
	end := c.f.setEncoding(false)
	if err != nil {
		c.f.sendQueue() // nobody waits for what did get into it
	}
	return end, err
}

// Ping sends a ping and waits for the answer, as [websocket.Conn.Ping] does.
// Read must be running at the same time.
func (c *Conn) Ping(ctx context.Context) error {
	err := c.ws.Ping(ctx)
	if err != nil && c.f.hasMoved() {
		return turnover.ErrMoved
	}
	return err
}

// Close does the closing handshake, as [websocket.Conn.Close] does. It does
// nothing if the connection has moved.
func (c *Conn) Close(code websocket.StatusCode, reason string) error {
	if !c.startClosing() {
		return nil
	}
	return c.ws.Close(code, reason)
}

// CloseNow closes the connection without a handshake. It does nothing if the
// connection has moved.
func (c *Conn) CloseNow() error {
	if !c.startClosing() {
		return nil
	}
	return c.ws.CloseNow()
}

func (c *Conn) startClosing() bool {
	c.own.Lock()
	defer c.own.Unlock()
	if c.f.hasMoved() {
		return false
	}
	c.closing = true
	return true
}

// A state is what moves besides the turnover.Conn. Any change to it needs a new version.
type state struct {
	Version     int
	Subprotocol string `json:",omitempty"`
	Extensions  string `json:",omitempty"`
	In          []byte `json:",omitempty"` // frames received, from the start of the first unread message
	Out         []byte `json:",omitempty"` // frames not yet sent, up to the end of a message
	Window      []byte `json:",omitempty"`
}

const stateVersion = 1

// Send moves the connection to the process that receives from link.
//
// Once that process is ready, Send pauses the connection and calls data with its
// WebSocket state. What data returns is what the other process gets from
// [turnover.Link.Receive], so it must contain the state, for [Resume]. If Send
// returns an error, the connection has not moved and works as before.
func (c *Conn) Send(ctx context.Context, link *turnover.Link, data func(state []byte) ([]byte, error)) error {
	paused := false
	err := link.SendFunc(ctx, c.f.sock, func() ([]byte, error) {
		c.own.Lock()
		if c.f.hasMoved() {
			c.own.Unlock()
			return nil, turnover.ErrMoved
		}
		if c.closing {
			c.own.Unlock()
			return nil, net.ErrClosed
		}
		paused = true
		c.f.pause()
		c.enc.Lock()
		st, err := c.snapshot()
		if err != nil {
			return nil, err
		}
		return data(st)
	})
	if paused {
		c.f.resume(err == nil)
		c.enc.Unlock()
		c.own.Unlock()
	}
	if err == nil {
		_ = c.ws.CloseNow() // wakes what still waits in the WebSocket package
	}
	return err
}

func (c *Conn) snapshot() ([]byte, error) {
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if err := c.f.err(); err != nil {
		return nil, err
	}
	return json.Marshal(state{
		Version:     stateVersion,
		Subprotocol: c.subprotocol,
		Extensions:  c.extensions,
		In:          append(bytes.Clone(c.f.message), c.f.in...),
		Out:         c.f.out,
		Window:      c.window,
	})
}

// Check reports whether [Resume] can use a state. Call it from the function given
// to [turnover.Link.Receive], so that a connection this version of the package
// cannot carry on stays with the old process.
func Check(state []byte) error {
	_, err := parseState(state)
	return err
}

func parseState(b []byte) (*state, error) {
	var version struct{ Version int }
	if err := json.Unmarshal(b, &version); err != nil {
		return nil, fmt.Errorf("WebSocket state: %w", err)
	}
	if version.Version != stateVersion {
		return nil, fmt.Errorf("WebSocket state version %d is not supported", version.Version)
	}
	st := new(state)
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(st); err != nil {
		return nil, fmt.Errorf("WebSocket state: %w", err)
	}
	if len(st.Window) > windowSize {
		return nil, errors.New("WebSocket state: compression window is too large")
	}
	return st, nil
}

// Resume carries on a WebSocket connection that another process sent. Of opts,
// which may be nil, it uses CompressionThreshold, OnPingReceived and
// OnPongReceived; the rest was settled when the connection was accepted. After
// an error, sock is only good for closing.
func Resume(sock *turnover.Conn, state []byte, opts *websocket.AcceptOptions) (*Conn, error) {
	st, err := parseState(state)
	if err != nil {
		return nil, err
	}
	// The WebSocket package makes connections only from handshakes, so it gets
	// one with the outcome of the real one. Nobody sees its reply.
	options := websocket.AcceptOptions{InsecureSkipVerify: true}
	if opts != nil {
		options.CompressionThreshold = opts.CompressionThreshold
		options.OnPingReceived = opts.OnPingReceived
		options.OnPongReceived = opts.OnPongReceived
	}
	r := &http.Request{Method: http.MethodGet, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}}
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", "AAAAAAAAAAAAAAAAAAAAAA==")
	if st.Subprotocol != "" {
		r.Header.Set("Sec-WebSocket-Protocol", st.Subprotocol)
		options.Subprotocols = []string{st.Subprotocol}
	}
	if st.Extensions != "" {
		r.Header.Set("Sec-WebSocket-Extensions", st.Extensions)
		options.CompressionMode = websocket.CompressionContextTakeover // unless Extensions says otherwise
	}
	f := newFrames(sock, nil)
	w := &replay{header: http.Header{}, f: f}
	ws, err := websocket.Accept(w, r, &options)
	if err != nil {
		return nil, err
	}
	c := newConn(ws, f, w.header)
	if c.extensions != st.Extensions || c.subprotocol != st.Subprotocol {
		return nil, fmt.Errorf("WebSocket state: cannot resume with extensions %q and subprotocol %q", st.Extensions, st.Subprotocol)
	}
	if len(st.Window) > 0 {
		f.in = windowMessage(st.Window)
		if _, _, err := ws.Read(context.Background()); err != nil {
			return nil, fmt.Errorf("WebSocket state: cannot restore the compression window: %w", err)
		}
		f.endMessage()
		c.window = st.Window
	}
	f.in = st.In
	f.queue(st.Out)
	f.sendQueue()
	return c, nil
}

// windowMessage returns a client's frame that holds window as a compressed
// message, in a stored block.
func windowMessage(window []byte) []byte {
	const finBinaryCompressed, masked = 0xc2, 0x80
	n := len(window)
	b := []byte{finBinaryCompressed, masked | 127}
	b = binary.BigEndian.AppendUint64(b, uint64(n+6))
	b = append(b, 0, 0, 0, 0) // a mask that changes nothing
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint16(b, uint16(n))
	b = binary.LittleEndian.AppendUint16(b, ^uint16(n))
	b = append(b, window...)
	return append(b, 0) // an empty stored block, less the four bytes that RFC 7692 leaves out
}

// replay is the http.ResponseWriter of the handshake in Resume.
type replay struct {
	header http.Header
	f      *frames
}

func (r *replay) Header() http.Header                          { return r.header }
func (r *replay) Write(b []byte) (int, error)                  { return len(b), nil }
func (r *replay) WriteHeader(int)                              {}
func (r *replay) Hijack() (net.Conn, *bufio.ReadWriter, error) { return r.f.hijacked() }
