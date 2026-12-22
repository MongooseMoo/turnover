package turnover

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
)

// BenchmarkWrite compares sending through a Conn with sending through crypto/tls.
func BenchmarkWrite(b *testing.B) {
	cert, pool, err := newCertificate()
	if err != nil {
		b.Fatal(err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}}
	for _, name := range []string{"crypto/tls", "turnover"} {
		b.Run(name, func(b *testing.B) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			defer l.Close()
			go func() {
				c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "turnover.test"})
				if err == nil {
					_, _ = io.Copy(io.Discard, c)
				}
			}()
			sock, err := l.Accept()
			if err != nil {
				b.Fatal(err)
			}
			var w net.Conn
			if name == "turnover" {
				w, err = Server(b.Context(), sock, config)
			} else {
				w = tls.Server(sock, config)
				err = w.(*tls.Conn).Handshake()
			}
			if err != nil {
				b.Fatal(err)
			}
			defer w.Close()
			data := make([]byte, 256<<10)
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if _, err := w.Write(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
