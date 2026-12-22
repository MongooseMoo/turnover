# Turnover

Live TCP and TLS connection handoff between processes, for Go.

A server can replace itself with a new version while its clients stay connected.
There is no proxy in front, no reconnect, and no second TLS handshake.

```go
// The old process
link, err := turnover.Start(exec.Command(newBinary))
for _, s := range sessions {
	err := link.Send(ctx, s.conn, s.state()) // on error, s.conn still works here
}

// The new process
link, err := turnover.Parent()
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

## How it works

`crypto/tls` does the handshake. Turnover then takes the session's secrets from
`Config.KeyLogWriter` and protects the records itself, so it always knows the
current keys and sequence numbers. To move a connection it interrupts any blocked
`Read` or `Write`, and sends the socket, the keys and every unprocessed byte to
the other process.

- **One owner.** The new process says it can take the connection, and only then
  does the old one give it up. If anything fails before that, the old process
  carries on, and a `Read` that was waiting does not notice.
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
- Listening sockets are not moved.
- A link carries live TLS keys. `Start` makes one that only the two processes can
  reach. With `NewLink`, that is up to you.
- Turnover has its own TLS record layer. It has not had an outside security review.
