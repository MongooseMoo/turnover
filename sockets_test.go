package turnover

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// On Windows, a socket that is not closed the right way leaves something behind
// for the next one with the same number: a moved connection then has the
// addresses of another, or none.
func TestMoveWhileSocketsComeAndGo(t *testing.T) {
	const workers = 16
	var moves atomic.Int64
	end := time.Now().Add(time.Second)
	var wg sync.WaitGroup
	for range workers {
		s, _ := tcpPair(t)
		c, err := Wrap(s)
		check(t, err)
		local, remote := s.LocalAddr().String(), s.RemoteAddr().String()
		sender, receiver := linkPair(t)
		ctx := testContext(t)
		wg.Go(func() {
			for time.Now().Before(end) {
				got := make(chan received, 1)
				go func() {
					c, _, err := receiver.Receive(ctx, nil)
					got <- received{conn: c, err: err}
				}()
				if err := sender.Send(ctx, c, nil); err != nil {
					t.Error("send", err)
					return
				}
				r := <-got
				moves.Add(1)
				if r.err != nil {
					t.Error("receive:", r.err)
					return
				}
				if l, p := r.conn.LocalAddr().String(), r.conn.RemoteAddr().String(); l != local || p != remote {
					t.Errorf("moved connection has addresses %s %s, want %s %s", l, p, local, remote)
					return
				}
				c = r.conn
			}
		})
	}
	for range 4 { // new sockets, some of which get the numbers of closed ones
		wg.Go(func() {
			for time.Now().Before(end) {
				if l, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
					l.Close()
				}
			}
		})
	}
	wg.Wait()
	t.Logf("%d moves", moves.Load())
}
