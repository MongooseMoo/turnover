package turnover

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
)

// Server performs the server side of a TLS handshake on conn with crypto/tls and
// returns a [Conn] that owns the connection from then on.
//
// It negotiates TLS 1.2 or 1.3 with an AEAD cipher suite, whatever else config
// allows, because only those connections can move. TLS 1.3 session resumption
// works as config says. TLS 1.2 sessions are never resumed, so a returning TLS
// 1.2 client does a full handshake.
//
// If the handshake fails the caller still owns conn and must close it.
func Server(ctx context.Context, conn net.Conn, config *tls.Config) (*Conn, error) {
	c, err := Wrap(conn)
	if err != nil {
		return nil, err
	}
	wire := &tap{Conn: conn}
	keys := new(keyLog)
	session := tls.Server(wire, keys.config(config))
	if err := session.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := session.ConnectionState()
	c.tls, err = newSession(state.Version, state.CipherSuite, keys, wire.written)
	if err != nil {
		return nil, err
	}
	c.tls.ServerName = state.ServerName
	c.tls.Protocol = state.NegotiatedProtocol
	for _, cert := range state.PeerCertificates {
		c.tls.PeerCertificates = append(c.tls.PeerCertificates, cert.Raw)
	}
	return c, nil
}

// A session is the TLS state of an established connection.
type session struct {
	TLSInfo
	Read, Write half
}

func (s *session) init() error {
	if known, ok := suites[s.CipherSuite]; !ok || known.version != s.Version {
		return fmt.Errorf("turnover: cannot continue %s with cipher suite 0x%04x", tls.VersionName(s.Version), s.CipherSuite)
	}
	if err := s.Read.init(s.CipherSuite); err != nil {
		return err
	}
	return s.Write.init(s.CipherSuite)
}

// newSession takes over the server side after a handshake whose secrets are in
// keys and whose outgoing bytes were written.
func newSession(version, id uint16, keys *keyLog, written []byte) (*session, error) {
	s := &session{TLSInfo: TLSInfo{Version: version, CipherSuite: id}}
	var err error
	if version == tls.VersionTLS13 {
		_, s.Read.Secret, err = keys.find("CLIENT_TRAFFIC_SECRET_0")
		if err == nil {
			_, s.Write.Secret, err = keys.find("SERVER_TRAFFIC_SECRET_0")
		}
	} else {
		err = s.derive12(keys, written)
	}
	if err != nil {
		return nil, err
	}
	if err := s.init(); err != nil {
		return nil, err
	}

	// crypto/tls has already used the write key: for Finished in TLS 1.2 and for
	// session tickets in TLS 1.3. Every such record decrypts with the next
	// sequence number, and no other record does.
	count := s.Write
	for rest := written; len(rest) >= recordHeaderLen; {
		end := recordHeaderLen + int(binary.BigEndian.Uint16(rest[3:]))
		if end > len(rest) {
			break
		}
		_, _, _ = count.open(bytes.Clone(rest[:end])) // advances Seq only when it decrypts
		rest = rest[end:]
	}
	s.Write.Seq = count.Seq
	if version == tls.VersionTLS12 {
		if s.Write.Seq != 1 {
			return nil, errors.New("turnover: derived keys do not match the handshake")
		}
		s.Read.Seq = 1 // the client's Finished
	}
	return s, nil
}

func (s *session) derive12(keys *keyLog, written []byte) error {
	clientRandom, master, err := keys.find("CLIENT_RANDOM")
	if err != nil {
		return err
	}
	const random = recordHeaderLen + 4 + 2 // record header, handshake header, version
	if len(written) < random+32 || written[0] != recordHandshake || written[recordHeaderLen] != 2 {
		return errors.New("turnover: no ServerHello in the handshake")
	}
	known, ok := suites[s.CipherSuite]
	if !ok {
		return fmt.Errorf("turnover: unsupported cipher suite 0x%04x", s.CipherSuite)
	}
	seed := append(bytes.Clone(written[random:random+32]), clientRandom...)
	block := prf12(known.hash, master, "key expansion", seed, 2*known.keyLen+2*known.ivLen)
	next := func(n int) []byte {
		part := bytes.Clone(block[:n])
		block = block[n:]
		return part
	}
	s.Read.Key, s.Write.Key = next(known.keyLen), next(known.keyLen)
	s.Read.IV, s.Write.IV = next(known.ivLen), next(known.ivLen)
	return nil
}

// A tap records what a handshake writes and never reads past the end of a TLS
// record, so whatever the client sends after its Finished stays in the kernel.
type tap struct {
	net.Conn
	written []byte
	header  []byte
	left    int
}

func (t *tap) Write(b []byte) (int, error) {
	n, err := t.Conn.Write(b)
	t.written = append(t.written, b[:n]...)
	return n, err
}

func (t *tap) Read(b []byte) (int, error) {
	if t.left > 0 {
		n, err := t.Conn.Read(b[:min(len(b), t.left)])
		t.left -= n
		return n, err
	}
	n, err := t.Conn.Read(b[:min(len(b), recordHeaderLen-len(t.header))])
	t.header = append(t.header, b[:n]...)
	if len(t.header) == recordHeaderLen {
		t.left = int(binary.BigEndian.Uint16(t.header[3:]))
		t.header = t.header[:0]
	}
	return n, err
}

// A keyLog receives the secrets of one handshake through Config.KeyLogWriter.
type keyLog struct {
	mu    sync.Mutex
	lines []string
}

type keyLogWriter struct {
	log  *keyLog
	next io.Writer
}

func (w keyLogWriter) Write(line []byte) (int, error) {
	w.log.mu.Lock()
	w.log.lines = append(w.log.lines, string(line))
	w.log.mu.Unlock()
	if w.next != nil {
		return w.next.Write(line)
	}
	return len(line), nil
}

func (k *keyLog) find(label string) (random, secret []byte, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, line := range k.lines {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != label {
			continue
		}
		if random, err = hex.DecodeString(fields[1]); err != nil {
			return nil, nil, err
		}
		secret, err = hex.DecodeString(fields[2])
		return random, secret, err
	}
	return nil, nil, fmt.Errorf("turnover: crypto/tls did not log %s", label)
}

// config returns base changed so that the handshake reports its secrets to k and
// can only end in a connection that is able to move.
func (k *keyLog) config(base *tls.Config) *tls.Config {
	c := base.Clone()
	c.KeyLogWriter = keyLogWriter{k, base.KeyLogWriter}
	c.MinVersion = max(base.MinVersion, tls.VersionTLS12)

	allowed := base.CipherSuites
	c.CipherSuites = []uint16{}
	for id, s := range suites {
		if s.version == tls.VersionTLS12 && (allowed == nil || slices.Contains(allowed, id)) {
			c.CipherSuites = append(c.CipherSuites, id)
		}
	}

	// The clone lives for one handshake, so tickets must use the keys of base.
	wrap, unwrap := base.WrapSession, base.UnwrapSession
	if wrap == nil {
		wrap = base.EncryptTicket
	}
	if unwrap == nil {
		unwrap = base.DecryptTicket
	}
	c.WrapSession = wrap
	c.UnwrapSession = func(ticket []byte, state tls.ConnectionState) (*tls.SessionState, error) {
		if state.Version < tls.VersionTLS13 {
			return nil, nil // crypto/tls does not log the secret of a resumed TLS 1.2 session
		}
		return unwrap(ticket, state)
	}

	if choose := base.GetConfigForClient; choose != nil {
		c.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			chosen, err := choose(hello)
			if chosen == nil || err != nil {
				return nil, err
			}
			return k.config(chosen), nil
		}
	}
	return c
}
