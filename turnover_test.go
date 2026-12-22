package turnover

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testTimeout = 30 * time.Second

func testContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// newCertificate returns a certificate for "turnover.test" and a pool that trusts it.
func newCertificate() (tls.Certificate, *x509.CertPool, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "turnover test"},
		DNSNames: []string{"turnover.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool, nil
}

func testConfigs(t *testing.T) (server, client *tls.Config) {
	cert, pool, err := newCertificate()
	check(t, err)
	return &tls.Config{Certificates: []tls.Certificate{cert}}, &tls.Config{RootCAs: pool, ServerName: "turnover.test"}
}

func tcpPair(t *testing.T) (server, client net.Conn) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	defer l.Close()
	client, err = net.Dial("tcp", l.Addr().String())
	check(t, err)
	server, err = l.Accept()
	check(t, err)
	t.Cleanup(func() { client.Close(); server.Close() })
	return server, client
}

// tlsPair connects a stock crypto/tls client to Server.
func tlsPair(t *testing.T, server, client *tls.Config) (*Conn, *tls.Conn) {
	t.Helper()
	s, c := tcpPair(t)
	peer := tls.Client(c, client)
	done := make(chan error, 1)
	go func() { done <- peer.Handshake() }()
	conn, err := Server(testContext(t), s, server)
	check(t, err)
	check(t, <-done)
	check(t, peer.SetDeadline(time.Now().Add(testTimeout)))
	return conn, peer
}

// linkPair returns both ends of a link made of a Unix domain socket.
func linkPair(t *testing.T) (sender, receiver *Link) {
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
	sender, receiver = NewLink(a.(*net.UnixConn)), NewLink(b.(*net.UnixConn))
	t.Cleanup(func() { sender.Close(); receiver.Close() })
	return sender, receiver
}

type received struct {
	conn *Conn
	data []byte
	err  error
}

func receive(t *testing.T, l *Link, check func([]byte) error) <-chan received {
	ctx := testContext(t)
	done := make(chan received, 1)
	go func() {
		c, data, err := l.Receive(ctx, check)
		done <- received{c, data, err}
	}()
	return done
}

func move(t *testing.T, sender, receiver *Link, c *Conn, data string) *Conn {
	t.Helper()
	done := receive(t, receiver, nil)
	check(t, sender.Send(testContext(t), c, []byte(data)))
	r := <-done
	check(t, r.err)
	if string(r.data) != data {
		t.Fatalf("data arrived as %q, want %q", r.data, data)
	}
	t.Cleanup(func() { r.conn.Close() })
	return r.conn
}

// talk checks that data flows both ways.
func talk(t *testing.T, server, client io.ReadWriter, text string) {
	t.Helper()
	for _, way := range []struct{ from, to io.ReadWriter }{{client, server}, {server, client}} {
		wrote := make(chan error, 1) // the text may not fit in the socket buffers
		go func() {
			n, err := way.from.Write([]byte(text))
			if err == nil && n != len(text) {
				err = io.ErrShortWrite
			}
			wrote <- err
		}()
		got := make([]byte, len(text))
		_, err := io.ReadFull(way.to, got)
		check(t, err)
		check(t, <-wrote)
		if string(got) != text {
			t.Fatalf("read %q, want %q", got, text)
		}
	}
}

func TestMovePlain(t *testing.T) {
	s, client := tcpPair(t)
	server, err := Wrap(s)
	check(t, err)
	sender, receiver := linkPair(t)
	for range 5 {
		talk(t, server, client, "before")
		old := server
		server = move(t, sender, receiver, server, "session")
		if _, err := old.Write([]byte("x")); err != ErrMoved {
			t.Fatalf("old Write: %v", err)
		}
		if _, err := old.Read(make([]byte, 1)); err != ErrMoved {
			t.Fatalf("old Read: %v", err)
		}
		check(t, old.Close())
	}
	talk(t, server, client, "after")
}

func TestMoveTLS(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	for id, s := range suites {
		if strings.Contains(tls.CipherSuiteName(id), "_RSA_") {
			continue // needs an RSA certificate, and differs from ECDSA only in the handshake
		}
		t.Run(tls.CipherSuiteName(id), func(t *testing.T) {
			client := clientConfig.Clone()
			client.MinVersion, client.MaxVersion = s.version, s.version
			client.CipherSuites = []uint16{id}
			client.NextProtos = []string{"moo"}
			serverConfig := serverConfig.Clone()
			serverConfig.NextProtos = []string{"moo"}
			conn, peer := tlsPair(t, serverConfig, client)
			sender, receiver := linkPair(t)
			for range 5 {
				talk(t, conn, peer, strings.Repeat("0123456789", 5000))
				conn = move(t, sender, receiver, conn, "")
			}
			talk(t, conn, peer, "after")
			info, ok := conn.TLS()
			if !ok || info.Version != s.version || info.Protocol != "moo" || info.ServerName != "turnover.test" {
				t.Fatalf("TLS() = %+v, %v", info, ok)
			}
			// crypto/tls picks the TLS 1.3 suite itself.
			if s.version == tls.VersionTLS12 && info.CipherSuite != id {
				t.Fatalf("negotiated %s", tls.CipherSuiteName(info.CipherSuite))
			}
			check(t, conn.Close())
			if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("client Read after Close: %v", err)
			}
		})
	}
}

// Every suite is checked against its own other direction, which covers the TLS
// 1.3 suites that crypto/tls would not choose.
func TestRecords(t *testing.T) {
	for id, s := range suites {
		make1 := func() *half {
			h := &half{Secret: bytes.Repeat([]byte{1}, s.hash().Size())}
			if s.version == tls.VersionTLS12 {
				h = &half{Key: bytes.Repeat([]byte{1}, s.keyLen), IV: bytes.Repeat([]byte{2}, s.ivLen)}
			}
			check(t, h.init(id))
			return h
		}
		w, r := make1(), make1()
		for i, size := range []int{0, 1, 100, maxPlaintext} {
			record, err := w.seal(nil, recordApplicationData, make([]byte, size))
			check(t, err)
			damaged := bytes.Clone(record)
			damaged[len(damaged)-1] ^= 1
			if _, _, err := r.open(damaged); err != alertError(alertBadRecordMAC) {
				t.Fatalf("%s: damaged record: %v", tls.CipherSuiteName(id), err)
			}
			kind, payload, err := r.open(record)
			check(t, err)
			if kind != recordApplicationData || len(payload) != size || r.Seq != uint64(i+1) {
				t.Fatalf("%s: got kind %d, %d bytes, seq %d", tls.CipherSuiteName(id), kind, len(payload), r.Seq)
			}
		}
	}
}

// A stream runs both ways, with calls blocked in Read and Write, while the
// connection moves again and again. No byte may be lost, repeated or reordered.
func TestMoveDuringTraffic(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	for _, secure := range []bool{false, true} {
		name := map[bool]string{false: "plain", true: "tls"}[secure]
		t.Run(name, func(t *testing.T) {
			var conn *Conn
			var peer net.Conn
			if secure {
				conn, peer = tlsPair(t, serverConfig, clientConfig)
			} else {
				s, c := tcpPair(t)
				var err error
				conn, err = Wrap(s)
				check(t, err)
				peer = c
			}
			sender, receiver := linkPair(t)

			const size = 8 << 20
			sent := make([]byte, size)
			_, _ = rand.Read(sent)
			clientDone := make(chan error, 2)
			go func() {
				_, err := peer.Write(sent)
				clientDone <- err
			}()
			go func() {
				got := make([]byte, size)
				half := size / 2
				_, err := io.ReadFull(peer, got[:half])
				time.Sleep(100 * time.Millisecond) // lets the server block in Write
				if err == nil {
					_, err = io.ReadFull(peer, got[half:])
				}
				if err == nil && !bytes.Equal(got, sent) {
					err = errors.New("the echo differs from what was sent")
				}
				clientDone <- err
			}()

			// echo returns what it had read but not written when c moved.
			echo := func(c *Conn, rest []byte) ([]byte, error) {
				buf := make([]byte, 64<<10)
				for {
					n, err := c.Write(rest)
					if err != nil {
						return rest[n:], err
					}
					if n, err = c.Read(buf); err != nil {
						return nil, err
					}
					rest = buf[:n]
				}
			}
			type result struct {
				rest []byte
				err  error
			}
			var rest []byte
			moves := 0
			for remaining := 2; remaining > 0; {
				stopped := make(chan result, 1)
				go func(c *Conn, rest []byte) {
					rest, err := echo(c, rest)
					stopped <- result{rest, err}
				}(conn, rest)
				select {
				case err := <-clientDone:
					check(t, err)
					remaining--
				case <-time.After(5 * time.Millisecond):
				}
				conn = move(t, sender, receiver, conn, "")
				moves++
				r := <-stopped
				if r.err != ErrMoved {
					t.Fatalf("echo stopped with %v", r.err)
				}
				rest = r.rest
			}
			t.Logf("%d moves", moves)
			if moves < 3 {
				t.Errorf("only %d moves happened during the traffic", moves)
			}
		})
	}
}

// A move that fails must not be noticed by a Read that is waiting.
func TestFailedMoves(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	conn, peer := tlsPair(t, serverConfig, clientConfig)
	reads := make(chan string, 1)
	readLine := func() {
		buf := make([]byte, 100)
		n, err := conn.Read(buf)
		if err != nil {
			reads <- err.Error()
			return
		}
		reads <- string(buf[:n])
	}
	stillWorks := func(t *testing.T, text string) {
		t.Helper()
		_, err := peer.Write([]byte(text))
		check(t, err)
		if got := <-reads; got != text {
			t.Fatalf("the waiting Read got %q, want %q", got, text)
		}
		go readLine()
		_, err = conn.Write([]byte(text))
		check(t, err)
		got := make([]byte, len(text))
		_, err = io.ReadFull(peer, got)
		check(t, err)
	}
	go readLine()

	sender, receiver := linkPair(t)
	t.Run("refused", func(t *testing.T) {
		for range 2 { // the link survives
			done := receive(t, receiver, func(data []byte) error { return errors.New("no room for " + string(data)) })
			err := sender.Send(testContext(t), conn, []byte("Q"))
			var refused *RefusedError
			if !errors.As(err, &refused) || refused.Reason != "no room for Q" {
				t.Fatalf("Send: %v", err)
			}
			if r := <-done; !errors.As(r.err, &refused) {
				t.Fatalf("Receive: %v", r.err)
			}
			stillWorks(t, "refused")
		}
	})
	t.Run("receiver not ready", func(t *testing.T) {
		sender, receiver := linkPair(t)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		if err := sender.Send(ctx, conn, nil); err != context.DeadlineExceeded {
			t.Fatalf("Send: %v", err)
		}
		stillWorks(t, "not ready")
		plain, other := tcpPair(t) // the link survives this too
		c, err := Wrap(plain)
		check(t, err)
		talk(t, move(t, sender, receiver, c, ""), other, "after waiting")
	})
	t.Run("receiver dies after the offer", func(t *testing.T) {
		sender, receiver := linkPair(t)
		died := receive(t, receiver, func([]byte) error { receiver.Close(); return nil })
		if err := sender.Send(testContext(t), conn, nil); err == nil {
			t.Fatal("Send succeeded")
		}
		if r := <-died; r.err == nil {
			t.Fatal("Receive succeeded")
		}
		stillWorks(t, "died")
	})
	t.Run("receiver hangs after the offer", func(t *testing.T) {
		sender, receiver := linkPair(t)
		sender.timeout = 50 * time.Millisecond
		release := make(chan struct{})
		hung := receive(t, receiver, func([]byte) error { <-release; return nil })
		if err := sender.Send(testContext(t), conn, nil); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Send: %v", err)
		}
		stillWorks(t, "hung")
		close(release)
		if r := <-hung; r.err == nil { // accepting late must not produce a second owner
			t.Fatal("Receive succeeded")
		}
		stillWorks(t, "still ours")
	})
	t.Run("sender finished", func(t *testing.T) {
		sender, receiver := linkPair(t)
		done := receive(t, receiver, nil)
		sender.Close()
		if r := <-done; r.err != io.EOF {
			t.Fatalf("Receive: %v", r.err)
		}
	})
	t.Run("closed connection", func(t *testing.T) {
		s, _ := tcpPair(t)
		c, err := Wrap(s)
		check(t, err)
		check(t, c.Close())
		done := receive(t, receiver, nil)
		if err := sender.Send(testContext(t), c, nil); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Send: %v", err)
		}
		check(t, sender.Send(testContext(t), conn, nil)) // and a good one still goes
		r := <-done
		check(t, r.err)
		if got := <-reads; got != ErrMoved.Error() {
			t.Fatalf("the waiting Read got %q", got)
		}
		talk(t, r.conn, peer, "moved at last")
	})
}

func TestUnknownState(t *testing.T) {
	for _, body := range []string{`{"Version":2}`, `{"Version":1,"New":1}`, `{}`, `x`, `{"Version":1,"TLS":{"Version":772,"CipherSuite":4865}}`} {
		if _, err := parseState([]byte(body)); err == nil {
			t.Errorf("state %s was accepted", body)
		}
	}
}

// A slow link delivers records in pieces, so moves happen with part of a record
// already read.
func TestMoveMidRecord(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	s, wire := tcpPair(t)
	near, far := net.Pipe()
	defer near.Close()
	go func() { // client to server, one small piece at a time
		buf := make([]byte, 7)
		for {
			n, err := near.Read(buf)
			if err != nil {
				return
			}
			if _, err := wire.Write(buf[:n]); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	go io.Copy(near, wire)
	peer := tls.Client(far, clientConfig)
	go peer.Handshake()
	conn, err := Server(testContext(t), s, serverConfig)
	check(t, err)

	want := strings.Repeat("slowly", 100)
	go peer.Write([]byte(want))
	sender, receiver := linkPair(t)
	got, partial := "", 0
	buf := make([]byte, 1000)
	for got != want {
		check(t, conn.SetReadDeadline(time.Now().Add(3*time.Millisecond)))
		n, err := conn.Read(buf)
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		got += string(buf[:n])
		if len(got) > len(want) {
			t.Fatalf("got %q", got)
		}
		if len(conn.raw) > 0 {
			partial++
		}
		conn = move(t, sender, receiver, conn, "")
	}
	if partial == 0 {
		t.Error("no move happened in the middle of a record")
	}
}

func TestDeadlines(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	conn, peer := tlsPair(t, serverConfig, clientConfig)

	check(t, conn.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Read: %v", err)
	}
	check(t, conn.SetReadDeadline(time.Time{}))

	// Fill the socket until a write times out, then go on from what it counted.
	data := make([]byte, 64<<20)
	for i := range data {
		data[i] = byte(i * 7 >> 3)
	}
	check(t, conn.SetWriteDeadline(time.Now().Add(50*time.Millisecond)))
	n, err := conn.Write(data)
	if !errors.Is(err, os.ErrDeadlineExceeded) || n == len(data) {
		t.Fatalf("Write: %d, %v", n, err)
	}
	check(t, conn.SetWriteDeadline(time.Time{}))
	const more = 100000
	go conn.Write(data[n : n+more])
	got := make([]byte, n+more)
	_, err = io.ReadFull(peer, got)
	check(t, err)
	if !bytes.Equal(got, data[:n+more]) {
		t.Fatal("data was lost or repeated around the timeout")
	}
	talk(t, conn, peer, "after")
}

func TestClientCloses(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	conn, peer := tlsPair(t, serverConfig, clientConfig)
	_, err := peer.Write([]byte("bye"))
	check(t, err)
	check(t, peer.CloseWrite())
	sender, receiver := linkPair(t)
	r := bufio.NewReader(conn)
	first, err := r.ReadByte()
	check(t, err)
	if _, err := io.ReadAll(r); err != nil {
		t.Fatal(err)
	}
	conn = move(t, sender, receiver, conn, "")
	if _, err := conn.Read(make([]byte, 1)); first != 'b' || err != io.EOF {
		t.Fatalf("Read after the client closed: %v", err)
	}
	_, err = conn.Write([]byte("goodbye")) // the other direction is still open
	check(t, err)
	got := make([]byte, 7)
	_, err = io.ReadFull(peer, got)
	check(t, err)
}

func TestResumption(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			client := clientConfig.Clone()
			client.MaxVersion = version
			client.ClientSessionCache = tls.NewLRUClientSessionCache(1)
			for i := range 3 {
				conn, peer := tlsPair(t, serverConfig, client)
				talk(t, conn, peer, "hello") // the client stores the ticket while reading
				want := version == tls.VersionTLS13 && i > 0
				if got := peer.ConnectionState().DidResume; got != want {
					t.Errorf("connection %d resumed: %v, want %v", i, got, want)
				}
				sender, receiver := linkPair(t)
				talk(t, move(t, sender, receiver, conn, ""), peer, "moved")
			}
		})
	}
}

func TestClientCertificateAndConfigForClient(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	client := clientConfig.Clone()
	client.Certificates = serverConfig.Certificates
	chosen := serverConfig.Clone()
	chosen.ClientAuth = tls.RequireAnyClientCert
	outer := &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return chosen, nil }}
	conn, peer := tlsPair(t, outer, client)
	sender, receiver := linkPair(t)
	conn = move(t, sender, receiver, conn, "")
	talk(t, conn, peer, "hello")
	info, _ := conn.TLS()
	if len(info.PeerCertificates) != 1 || !bytes.Equal(info.PeerCertificates[0], client.Certificates[0].Certificate[0]) {
		t.Fatalf("PeerCertificates = %x", info.PeerCertificates)
	}
}

// clientSide returns a Conn that plays the client of an established session, so
// that a test can send what crypto/tls clients never do.
func clientSide(t *testing.T, server *Conn, wire net.Conn) *Conn {
	c, err := Wrap(wire)
	check(t, err)
	s := *server.tls
	s.Read = half{Secret: bytes.Clone(server.tls.Write.Secret), Seq: server.tls.Write.Seq}
	s.Write = half{Secret: bytes.Clone(server.tls.Read.Secret), Seq: server.tls.Read.Seq}
	check(t, s.init())
	c.tls = &s
	return c
}

func (c *Conn) updateKeys(t *testing.T, requested byte) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var err error
	c.pending, err = c.tls.Write.seal(c.pending, recordHandshake, []byte{24, 0, 0, 1, requested})
	check(t, err)
	check(t, c.tls.Write.update(c.tls.CipherSuite))
	check(t, c.flush())
}

func TestKeyUpdate(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	s, wire := tcpPair(t)
	go tls.Client(wire, clientConfig).Handshake()
	conn, err := Server(testContext(t), s, serverConfig)
	check(t, err)
	peer := clientSide(t, conn, wire)
	sender, receiver := linkPair(t)
	for i := range 6 {
		peer.updateKeys(t, byte(i%2))
		talk(t, conn, peer, "new keys")
		conn = move(t, sender, receiver, conn, "")
		talk(t, conn, peer, "moved")
	}

	// A client may not make us do endless work without sending data.
	go func() {
		for range maxUselessRecords + 1 {
			peer.updateKeys(t, 0)
		}
	}()
	if _, err := conn.Read(make([]byte, 1)); err != alertError(alertUnexpectedMessage) {
		t.Fatalf("Read after a flood of key updates: %v", err)
	}
}

func TestPendingRecordIsSentAfterMove(t *testing.T) {
	serverConfig, clientConfig := testConfigs(t)
	server, client := tlsPair(t, serverConfig, clientConfig)
	sender, receiver := linkPair(t)
	wrote := make(chan int, 1)
	go func() {
		n, _ := server.Write(make([]byte, 64<<20))
		wrote <- n
	}()
	time.Sleep(200 * time.Millisecond) // the client does not read, so Write is stuck by now
	move(t, sender, receiver, server, "")
	n := <-wrote
	_, err := io.ReadFull(client, make([]byte, n)) // the new owner writes nothing
	check(t, err)
}
