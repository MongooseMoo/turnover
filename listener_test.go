package turnover

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// acceptAndEcho serves clients until ln is closed.
func acceptAndEcho(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}()
	}
}

func tryEcho(address string) error {
	c, err := net.DialTimeout("tcp", address, testTimeout)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		return err
	}
	if _, err := io.WriteString(c, "hello"); err != nil {
		return err
	}
	_, err = io.ReadFull(c, make([]byte, 5))
	return err
}

func TestMoveListenerWhileClientsConnect(t *testing.T) {
	first, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	ln := first.(*net.TCPListener)
	defer func() { ln.Close() }()
	address := ln.Addr().String()
	sender, receiver := linkPair(t)
	ctx := testContext(t)

	var clients sync.WaitGroup
	var served atomic.Int64
	stop := make(chan struct{})
	for range 4 {
		clients.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := tryEcho(address); err != nil {
					t.Errorf("after %d clients: %v", served.Load(), err)
					return
				}
				served.Add(1)
				time.Sleep(time.Millisecond) // leaves the system some ports
			}
		})
	}
	const moves = 40
	for range moves {
		stopped := make(chan error, 1)
		go func(ln net.Listener) { stopped <- acceptAndEcho(ln) }(ln)
		time.Sleep(10 * time.Millisecond)
		type result struct {
			ln   *net.TCPListener
			data []byte
			err  error
		}
		got := make(chan result, 1)
		go func() {
			ln, data, err := receiver.ReceiveListener(ctx)
			got <- result{ln, data, err}
		}()
		check(t, sender.SendListener(ctx, ln, []byte("data")))
		if err := <-stopped; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept: %v", err)
		}
		r := <-got
		check(t, r.err)
		if string(r.data) != "data" || r.ln.Addr().String() != address {
			t.Fatalf("got %q and address %v", r.data, r.ln.Addr())
		}
		ln = r.ln
	}
	go acceptAndEcho(ln)
	close(stop)
	clients.Wait()
	t.Logf("%d clients during %d moves", served.Load(), moves)
}

func TestFailedListenerMove(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	ln := l.(*net.TCPListener)
	defer ln.Close()
	go acceptAndEcho(ln)
	ctx := testContext(t)
	sender, receiver := linkPair(t)

	done := receive(t, receiver, nil) // expects a connection
	var refused *RefusedError
	if err := sender.SendListener(ctx, ln, nil); !errors.As(err, &refused) {
		t.Fatalf("SendListener: %v", err)
	}
	if r := <-done; !errors.As(r.err, &refused) {
		t.Fatalf("Receive: %v", r.err)
	}
	check(t, tryEcho(ln.Addr().String()))

	s, client := tcpPair(t)
	c, err := Wrap(s)
	check(t, err)
	go func() {
		_, _, err := receiver.ReceiveListener(ctx) // expects a listener
		done <- received{err: err}
	}()
	if err := sender.Send(ctx, c, nil); !errors.As(err, &refused) {
		t.Fatalf("Send: %v", err)
	}
	if r := <-done; !errors.As(r.err, &refused) {
		t.Fatalf("ReceiveListener: %v", r.err)
	}
	talk(t, c, client, "still here")

	receiver.Close()
	if err := sender.SendListener(ctx, ln, nil); err == nil {
		t.Fatal("SendListener succeeded without a receiver")
	}
	check(t, tryEcho(ln.Addr().String()))
}
