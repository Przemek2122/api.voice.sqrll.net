package main

import (
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	// pingInterval is how often the server sends a native WebSocket ping
	// control frame (opcode 0x9) to keep connections alive. Cloudflare (and
	// other proxies) drop idle WebSocket connections after ~100 seconds, so a
	// 30-second ping keeps every connection comfortably under that threshold
	// and refreshes the read deadline frequently (see pongWait below).
	pingInterval = 30 * time.Second

	// pongWait is how long we allow without hearing from the peer before
	// declaring it dead. It MUST be comfortably greater than pingInterval so a
	// peer that misses one or two ping/pong cycles (network jitter, GC pause, a
	// browser tab that is backgrounded or a phone that is locked — both of which
	// pause WebSocket processing) is not wrongly dropped. A 3:1 ratio means even
	// two consecutive lost pings are tolerated before the read deadline fires.
	//
	// A previous value of 70s with a 60s ping left only 10s of tolerance, so a
	// single delayed pong expired the read deadline and dropped healthy
	// connections after roughly one minute — exactly the reported symptom.
	pongWait = 90 * time.Second

	// pingWriteTimeout bounds how long a single ping write may block before the
	// connection is considered dead and closed.
	pingWriteTimeout = 10 * time.Second

	// writeTimeout bounds each data write on the audio/signaling path. It keeps
	// one slow or stalled client from holding a room's write mutex and freezing
	// everyone else's stream (head-of-line blocking).
	writeTimeout = 2 * time.Second

	// screenWriteTimeout is the same bound for the (larger) screen-share data
	// path. Screen keyframes can be a few MB, so the budget is more generous.
	screenWriteTimeout = 5 * time.Second
)

// writeMessage sets a short write deadline and writes a single message. It is
// used on every mutex-protected data-path write so a stalled client fails fast
// (and is then dropped by the caller) instead of blocking the whole room.
func writeMessage(conn *websocket.Conn, messageType int, data []byte, timeout time.Duration) error {
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	return conn.WriteMessage(messageType, data)
}

// readMessage reads one message and, on success, refreshes the read deadline.
//
// The read deadline (pongWait) is what detects dead connections, but it must
// never fire on a healthy, actively-streaming client. The pong handler refreshes
// the deadline when an idle client answers a ping, but a client that is
// continuously sending data can have its pong delayed or dropped (a backgrounded
// tab, a locked phone, network reordering). Refreshing the deadline on every
// successfully-read message guarantees the deadline only expires once the peer
// has been genuinely silent (no data AND no pong) for pongWait.
func readMessage(conn *websocket.Conn) (int, []byte, error) {
	messageType, data, err := conn.ReadMessage()
	if err == nil {
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))
	}
	return messageType, data, err
}

// startHeartbeat configures a WebSocket connection with the standard gorilla
// keep-alive pattern and starts a background ping goroutine:
//
//   - SetPongHandler: a pong from the peer extends the read deadline, so an
//     idle-but-alive client never times out.
//   - SetReadDeadline(pongWait): if the peer neither sends data nor answers a
//     ping within pongWait, the handler's read returns a timeout and the
//     connection is torn down. This detects half-dead clients (laptop sleep,
//     network drop without FIN) that would otherwise leak forever.
//   - The ping goroutine sends a native ping (opcode 0x9) every pingInterval.
//     If the write fails, the peer is gone, so the connection is closed to
//     unblock the handler's read loop.
//
// It returns a stop function that cleanly terminates the goroutine.
func startHeartbeat(conn *websocket.Conn) func() {
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(pongWait))
	})
	_ = conn.SetReadDeadline(time.Now().Add(pongWait))

	stop := make(chan struct{})
	var once sync.Once

	goSafe(func() {
		ticker := time.NewTicker(pingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				deadline := time.Now().Add(pingWriteTimeout)
				if err := conn.WriteControl(websocket.PingMessage, nil, deadline); err != nil {
					// The peer is gone (write failed). Close the connection so
					// the handler's blocked read unblocks and cleans up.
					_ = conn.Close()
					return
				}
			case <-stop:
				return
			}
		}
	})

	return func() {
		once.Do(func() { close(stop) })
	}
}
