# Turnover

Live TCP, TLS and WebSocket connection handoff between processes, for Go.

A server can replace itself with a new version while its clients stay connected.
There is no proxy in front, no reconnect, and no second TLS handshake.

```go
// The old process
link, err := turnover.Start(exec.Command(newBinary))
err = link.SendListener(ctx, listener, nil)
for _, s := range sessions {
	err := link.Send(ctx, s.conn, s.state()) // on error, s.conn still works here
}

// The new process
link, err := turnover.Parent()
listener, _, err := link.ReceiveListener(ctx)
go acceptClients(listener)
for {
	conn, state, err := link.Receive(ctx, nil)
	if err == io.EOF {
		break
	}
	go serve(conn, state)
}
```

The old process gets its connections from `turnover.Wrap(conn)`, or from
`turnover.Server(ctx, conn, tlsConfig)` for TLS. Both return a `net.Conn`.
Processes that did not start each other can use `turnover.NewLink` over a Unix
domain socket.

## WebSocket

The package `turnover/websocket` moves connections of
[`github.com/coder/websocket`](https://github.com/coder/websocket). The HTTP
server's listener has to return `turnover.Conn` connections.

```go
// The old process
conn, err := websocket.Accept(w, r, options)
err = conn.Send(ctx, link, func(state []byte) ([]byte, error) {
	return json.Marshal(session{WebSocket: state, User: user})
})

// The new process
sock, data, err := link.Receive(ctx, nil)
// unmarshal data into s
conn, err := websocket.Resume(sock, s.WebSocket, options)
```

A message that is half received or half sent during the move arrives whole, and
once. Compression carries on, including with context takeover. Messages are read
and written whole; there are no streaming readers or writers.

## How it works

`crypto/tls` does the handshake. Turnover then takes the session's secrets from
`Config.KeyLogWriter` and protects the records itself, so it always knows the
current keys and sequence numbers. To move a connection it interrupts any blocked
`Read` or `Write`, and sends the socket, the keys and every unprocessed byte to
the other process.

- **One owner.** The new process says it can take the connection, and only then
  does the old one give it up. If anything fails before that, the old process
  carries on, and a `Read` that was waiting does not notice.
- **No closed door.** The listening socket stays open throughout. Clients who
  connect during the upgrade wait for the new process to accept them.
- **Nothing lost.** `Write` reports exactly how much moved with the connection,
  including when the client had stopped reading.

## Systems

| System | How the socket moves |
| --- | --- |
| Linux, macOS, the BSDs, Solaris, illumos, AIX | `SCM_RIGHTS` |
| Windows | `WSADuplicateSocket` |
| Plan 9, js, wasip1 | compiles; moving returns `errors.ErrUnsupported` |

`.github/workflows/ci.yml` lists the systems the tests run on. Go 1.26 or later.

## Limits

- Server side only.
- TLS 1.2 and 1.3 with AEAD cipher suites (AES-GCM, ChaCha20-Poly1305). Clients
  that offer nothing else cannot connect.
- TLS 1.2 sessions are not resumed. TLS 1.3 sessions are.
- Both processes run on the same machine.
- Listening sockets move if they are TCP.
- A link carries live TLS keys. `Start` makes one that only the two processes can
  reach. With `NewLink`, that is up to you.
- Turnover has its own TLS record layer. It has not had an outside security review.
