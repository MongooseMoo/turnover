// Package turnover moves live TCP and TLS connections from one process to
// another, so a server can be replaced by a new version of itself while its
// clients stay connected.
//
// The old process accepts connections and hands each to [Wrap], or to [Server]
// for TLS, and serves the [Conn] it gets back. To upgrade, it starts the new
// version with [Start], moves the listening socket with [Link.SendListener] and
// every connection with [Link.Send]:
//
//	link, err := turnover.Start(exec.Command(newBinary))
//	err = link.SendListener(ctx, listener, nil)
//	for _, s := range sessions {
//		err := link.Send(ctx, s.conn, s.state())
//	}
//
// The new process takes them with [Link.ReceiveListener] and [Link.Receive]:
//
//	link, err := turnover.Parent()
//	listener, _, err := link.ReceiveListener(ctx)
//	go acceptClients(listener)
//	for {
//		conn, state, err := link.Receive(ctx, nil)
//		if err == io.EOF {
//			break
//		}
//		go serve(conn, state)
//	}
//
// The client sees none of this. TLS goes on with the same keys and there is no
// second handshake.
//
// A move succeeds or fails as a whole. If it fails for any reason, the old
// process still has a working connection. If the new process dies after the old
// one committed, the connection is lost with it.
//
// Data that the program has taken from Read but not dealt with, such as half a
// line in a bufio.Reader, is the program's to send along. [Link.SendFunc] asks
// for it when the other process is ready.
//
// WebSocket connections move with the package
// [github.com/MongooseMoo/turnover/websocket].
package turnover
