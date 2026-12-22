//go:build !js

package websocket

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/MongooseMoo/turnover"
)

const testTimeout = 30 * time.Second

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

// smallBuffers lets a client that does not read stop the server after little data.
func smallBuffers(c net.Conn) error {
	return errors.Join(c.(*net.TCPConn).SetReadBuffer(256<<10), c.(*net.TCPConn).SetWriteBuffer(256<<10))
}

// listener makes every connection a turnover.Conn.
type listener struct {
	net.Listener
	config *tls.Config // nil for no TLS
}

func (l listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if err := smallBuffers(c); err != nil {
		return nil, err
	}
	if l.config == nil {
		return turnover.Wrap(c)
	}
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	return turnover.Server(ctx, c, l.config)
}

// serve starts an HTTP server that accepts WebSocket connections.
func serve(t *testing.T, config *tls.Config, opts *websocket.AcceptOptions) (address string, conns <-chan *Conn) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	accepted := make(chan *Conn, 1)
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Accept(w, r, opts)
		if err != nil {
			t.Error(err)
			return
		}
		accepted <- c
	})}
	go s.Serve(listener{l, config})
	t.Cleanup(func() { s.Close() })
	return l.Addr().String(), accepted
}

func tlsConfig(t *testing.T) *tls.Config {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	check(t, err)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// pair connects a client of the WebSocket package to a Conn.
func pair(t *testing.T, secure bool, mode websocket.CompressionMode) (*Conn, *websocket.Conn) {
	var config *tls.Config
	scheme := "ws://"
	if secure {
		config, scheme = tlsConfig(t), "wss://"
	}
	address, conns := serve(t, config, &websocket.AcceptOptions{CompressionMode: mode, Subprotocols: []string{"b", "a"}})
	client, _, err := websocket.Dial(testContext(t), scheme+address, &websocket.DialOptions{
		CompressionMode: mode,
		Subprotocols:    []string{"a"},
		HTTPClient: &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				c, err := new(net.Dialer).DialContext(ctx, network, address)
				if err == nil {
					err = smallBuffers(c)
				}
				return c, err
			},
		}},
	})
	check(t, err)
	client.SetReadLimit(-1)
	c := <-conns
	c.SetReadLimit(-1)
	t.Cleanup(func() { client.CloseNow(); c.CloseNow() })
	return c, client
}

func linkPair(t *testing.T) (sender, receiver *turnover.Link) {
	dir, err := os.MkdirTemp("", "to") // t.TempDir is too long for a socket on macOS
	check(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	check(t, err)
	defer l.Close()
	a, err := net.Dial("unix", l.Addr().String())
	check(t, err)
	b, err := l.Accept()
	check(t, err)
	sender, receiver = turnover.NewLink(a.(*net.UnixConn)), turnover.NewLink(b.(*net.UnixConn))
	t.Cleanup(func() { sender.Close(); receiver.Close() })
	return sender, receiver
}

func justState(state []byte) ([]byte, error) { return state, nil }

func move(t *testing.T, sender, receiver *turnover.Link, c *Conn) *Conn {
	t.Helper()
	type received struct {
		c   *Conn
		err error
	}
	done := make(chan received, 1)
	ctx := testContext(t)
	go func() {
		sock, state, err := receiver.Receive(ctx, Check)
		if err != nil {
			done <- received{nil, err}
			return
		}
		c, err := Resume(sock, state, nil)
		done <- received{c, err}
	}()
	check(t, c.Send(ctx, sender, justState))
	r := <-done
	check(t, r.err)
	r.c.SetReadLimit(-1)
	t.Cleanup(func() { r.c.CloseNow() })
	return r.c
}

// text returns message number i, which has something in common with earlier ones.
func text(i int) []byte {
	return []byte(fmt.Sprintf("message %d %s", i, strings.Repeat(fmt.Sprintf("You see mongoose %d here. ", i%7), i*i%300)))
}

// leftover is a message that echo read and could not answer.
type leftover struct {
	p   []byte
	err error
}

// echo answers messages until the connection moves.
func echo(ctx context.Context, c *Conn) leftover {
	for {
		kind, p, err := c.Read(ctx)
		if err == nil {
			err = c.Write(ctx, kind, p)
		}
		if errors.Is(err, turnover.ErrMoved) {
			return leftover{p, nil}
		}
		if err != nil {
			return leftover{nil, err}
		}
	}
}

func TestMoveDuringTraffic(t *testing.T) {
	modes := map[string]websocket.CompressionMode{
		"uncompressed":        websocket.CompressionDisabled,
		"context takeover":    websocket.CompressionContextTakeover,
		"no context takeover": websocket.CompressionNoContextTakeover,
	}
	for name, mode := range modes {
		for _, secure := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/tls=%v", name, secure), func(t *testing.T) {
				t.Parallel()
				ctx := testContext(t)
				server, client := pair(t, secure, mode)
				if got := server.Subprotocol(); got != "a" {
					t.Fatalf("subprotocol %q", got)
				}
				if compressed := server.extensions != ""; compressed != (mode != websocket.CompressionDisabled) {
					t.Fatalf("extensions %q", server.extensions)
				}
				const messages = 400
				failed := make(chan error, 2)
				go func() {
					for i := range messages {
						if err := client.Write(ctx, websocket.MessageText, text(i)); err != nil {
							failed <- err
							return
						}
						if i%10 == 0 {
							if err := client.Ping(ctx); err != nil {
								failed <- err
								return
							}
						}
						time.Sleep(time.Millisecond)
					}
				}()
				go func() {
					for i := range messages {
						_, p, err := client.Read(ctx)
						if err == nil && !bytes.Equal(p, text(i)) {
							err = fmt.Errorf("answer %d is %.40q", i, p)
						}
						if err != nil {
							failed <- err
							return
						}
					}
					failed <- nil
				}()

				sender, receiver := linkPair(t)
				moves := 0
				for {
					stopped := make(chan leftover, 1)
					go func(c *Conn) { stopped <- echo(ctx, c) }(server)
					select {
					case err := <-failed:
						check(t, err)
						if keeps := len(server.window) > 0; keeps != (mode == websocket.CompressionContextTakeover) {
							t.Errorf("window of %d bytes", len(server.window))
						}
						if server.Subprotocol() != "a" {
							t.Errorf("subprotocol %q", server.Subprotocol())
						}
						t.Logf("%d moves", moves)
						return
					case <-time.After(10 * time.Millisecond):
					}
					old := server
					server = move(t, sender, receiver, old)
					moves++
					unanswered := <-stopped
					check(t, unanswered.err)
					if unanswered.p != nil {
						check(t, server.Write(ctx, websocket.MessageText, unanswered.p))
					}
				}
			})
		}
	}
}

// rawClient returns a connection on which a client's bytes can be sent one by one.
func rawClient(t *testing.T) (*Conn, net.Conn, *bufio.Reader) {
	address, conns := serve(t, nil, nil)
	client, err := net.Dial("tcp", address)
	check(t, err)
	t.Cleanup(func() { client.Close() })
	check(t, client.SetDeadline(time.Now().Add(testTimeout)))
	_, err = io.WriteString(client, "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n")
	check(t, err)
	r := bufio.NewReader(client)
	reply, err := http.ReadResponse(r, nil)
	check(t, err)
	if reply.StatusCode != http.StatusSwitchingProtocols {
		t.Fatal(reply.Status)
	}
	return <-conns, client, r
}

func TestMoveAtEveryByte(t *testing.T) {
	server, client, r := rawClient(t)
	sender, receiver := linkPair(t)
	mask := "\x00\x00\x00\x00"
	long := strings.Repeat("x", 130)
	stream := "\x01\x85" + mask + "Hello" + // a message in three fragments
		"\x89\x82" + mask + "p1" + // with a ping inside
		"\x00\x87" + mask + ", there" +
		"\x80\xfe\x00\x82" + mask + long +
		"\x89\x82" + mask + "p2" +
		"\x81\x82" + mask + "ok"
	ctx := testContext(t)
	for split := range len(stream) {
		_, err := io.WriteString(client, stream[:split])
		check(t, err)
		type result struct {
			p   []byte
			err error
		}
		var got []string
		read := func(c *Conn, done chan<- result) {
			for {
				_, p, err := c.Read(ctx)
				done <- result{p, err}
				if err != nil || string(p) == "ok" {
					return
				}
			}
		}
		results := make(chan result, 8)
		go read(server, results)
		if split%2 == 0 {
			time.Sleep(time.Millisecond) // let it read what there is
		}
		server = move(t, sender, receiver, server)
		for r := range results {
			if errors.Is(r.err, turnover.ErrMoved) {
				break
			}
			check(t, r.err)
			got = append(got, string(r.p))
		}
		_, err = io.WriteString(client, stream[split:])
		check(t, err)
		results = make(chan result, 8)
		go read(server, results)
		for len(got) < 2 {
			r := <-results
			check(t, r.err)
			got = append(got, string(r.p))
		}
		if got[0] != "Hello, there"+long || got[1] != "ok" {
			t.Fatalf("split at %d: read %q", split, got)
		}
		check(t, server.Write(ctx, websocket.MessageText, []byte("end")))
		pongs := map[string]int{}
		for {
			frame := make([]byte, 2)
			_, err := io.ReadFull(r, frame)
			check(t, err)
			payload := make([]byte, frame[1])
			_, err = io.ReadFull(r, payload)
			check(t, err)
			if string(payload) == "end" {
				break
			}
			if frame[0] != 0x8a {
				t.Fatalf("split at %d: unexpected frame % x %q", split, frame, payload)
			}
			pongs[string(payload)]++
		}
		if pongs["p1"] == 0 || pongs["p2"] == 0 {
			t.Fatalf("split at %d: pings answered: %v", split, pongs)
		}
	}
}

// stall starts a Write that cannot finish, because the client does not read.
func stall(ctx context.Context, c *Conn) (message []byte, wrote <-chan error) {
	message = make([]byte, 4<<20)
	rand.Read(message)
	done := make(chan error, 1)
	go func() { done <- c.Write(ctx, websocket.MessageBinary, message) }()
	time.Sleep(200 * time.Millisecond)
	return message, done
}

func TestMoveWhileClientDoesNotRead(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", secure), func(t *testing.T) {
			ctx := testContext(t)
			server, client := pair(t, secure, websocket.CompressionDisabled)
			message, wrote := stall(ctx, server)
			sender, receiver := linkPair(t)

			// First a move that the other process refuses.
			refused := make(chan error, 1)
			go func() {
				_, _, err := receiver.Receive(ctx, func([]byte) error { return errors.New("not today") })
				refused <- err
			}()
			var refusal *turnover.RefusedError
			if err := server.Send(ctx, sender, justState); !errors.As(err, &refusal) {
				t.Fatalf("Send: %v", err)
			}
			<-refused
			select {
			case err := <-wrote:
				t.Fatalf("Write returned early: %v", err)
			default:
			}

			moved := move(t, sender, receiver, server)
			check(t, <-wrote)
			_, p, err := client.Read(ctx) // the new owner writes nothing
			check(t, err)
			if !bytes.Equal(p, message) {
				t.Fatal("the message changed on the way")
			}
			go echo(ctx, moved)
			check(t, client.Write(ctx, websocket.MessageText, []byte("still here?")))
			_, p, err = client.Read(ctx)
			check(t, err)
			if string(p) != "still here?" {
				t.Fatalf("read %q", p)
			}
		})
	}
}

func TestFailedMove(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("tls=%v", secure), func(t *testing.T) {
			ctx := testContext(t)
			server, client := pair(t, secure, websocket.CompressionContextTakeover)
			message, wrote := stall(ctx, server)
			go func() {
				kind, p, err := server.Read(ctx) // waits through the failed move
				if err == nil {
					err = server.Write(ctx, kind, p)
				}
				if err != nil {
					t.Error(err)
				}
			}()
			sender, receiver := linkPair(t)
			go receiver.Receive(ctx, nil)
			stop := errors.New("stop")
			if err := server.Send(ctx, sender, func([]byte) ([]byte, error) { return nil, stop }); err != stop {
				t.Fatalf("Send: %v", err)
			}
			_, p, err := client.Read(ctx)
			check(t, err)
			check(t, <-wrote)
			if !bytes.Equal(p, message) {
				t.Fatal("the message changed on the way")
			}
			check(t, client.Write(ctx, websocket.MessageText, text(20)))
			_, p, err = client.Read(ctx)
			check(t, err)
			if !bytes.Equal(p, text(20)) {
				t.Fatalf("read %q", p)
			}
		})
	}
}

func TestClosing(t *testing.T) {
	ctx := testContext(t)
	server, client := pair(t, false, websocket.CompressionDisabled)
	sender, receiver := linkPair(t)
	moved := move(t, sender, receiver, server)

	// The old connection is of no more use, and closing it harms nobody.
	if _, _, err := server.Read(ctx); err != turnover.ErrMoved {
		t.Errorf("Read: %v", err)
	}
	if err := server.Write(ctx, websocket.MessageText, nil); err != turnover.ErrMoved {
		t.Errorf("Write: %v", err)
	}
	if err := server.Ping(ctx); err != turnover.ErrMoved {
		t.Errorf("Ping: %v", err)
	}
	check(t, server.Close(websocket.StatusNormalClosure, ""))
	check(t, server.CloseNow())

	go client.Read(ctx)
	check(t, moved.Close(websocket.StatusGoingAway, "bye"))
	go receiver.Receive(ctx, nil)
	if err := moved.Send(ctx, sender, justState); err != net.ErrClosed {
		t.Errorf("Send after Close: %v", err)
	}

	server, client = pair(t, false, websocket.CompressionDisabled)
	sender, receiver = linkPair(t) // the other one still has a Receive waiting
	moved = move(t, sender, receiver, server)
	go client.Close(4001, "done")
	if _, _, err := moved.Read(ctx); websocket.CloseStatus(err) != 4001 {
		t.Errorf("Read: %v", err)
	}
}

func TestContextEndsWrite(t *testing.T) {
	server, _ := pair(t, false, websocket.CompressionDisabled)
	ctx, cancel := context.WithCancel(context.Background())
	_, wrote := stall(ctx, server)
	cancel()
	if err := <-wrote; !errors.Is(err, context.Canceled) {
		t.Errorf("Write: %v", err)
	}
	if _, _, err := server.Read(testContext(t)); err == nil {
		t.Error("the connection is still open")
	}
}

func TestStateFormat(t *testing.T) {
	// The format is a contract between versions. Changing it means changing stateVersion.
	got, err := json.Marshal(state{1, "s", "e", []byte{1}, []byte{2}, []byte{3}})
	check(t, err)
	const want = `{"Version":1,"Subprotocol":"s","Extensions":"e","In":"AQ==","Out":"Ag==","Window":"Aw=="}`
	if string(got) != want {
		t.Errorf("state is written as\n%s\nwant\n%s", got, want)
	}
	check(t, Check(got))
	for _, bad := range []string{"", "{}", `{"Version":2}`, `{"Version":1,"New":1}`} {
		if Check([]byte(bad)) == nil {
			t.Errorf("Check accepted %s", bad)
		}
	}
}
