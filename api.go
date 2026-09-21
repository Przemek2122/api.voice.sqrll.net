package main

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/gorilla/websocket"
	"github.com/pion/webrtc/v4"
)

// maxAudioReadBytes bounds the size of a single message the server will accept
// on the audio WebSocket. Without an explicit limit gorilla allows unbounded
// frames, so a client could send a huge frame and force the server to allocate
// it all in memory before the relay's safety valve ever sees it.
const maxAudioReadBytes = 1 << 20

// maxBodyBytes bounds the size of a REST request body. Room create/update/remove
// payloads are tiny; this prevents a client from forcing a large allocation
// while the JSON decoder reads the body.
const maxBodyBytes = 64 << 10

// handshakeParamHeaders maps a WebSocket handshake query parameter to the HTTP
// header that may be supplied instead. Headers let clients pass the room token
// (a credential) and user id (PII) without them landing in reverse-proxy access
// logs, browser history, or the Referer header. The query string remains fully
// supported for backward compatibility — notably for browser WebSocket clients,
// whose native API cannot set custom headers.
var handshakeParamHeaders = map[string]string{
	"room":   "X-Room-Id",
	"userid": "X-User-Id",
	"token":  "X-Room-Token",
	"role":   "X-Role",
	"target": "X-Target-User-Id",
}

// paramValue resolves a WebSocket handshake parameter, preferring the HTTP
// header when present and falling back to the query string. If both are
// supplied, the header wins (it is the more private, less likely to be logged
// channel).
func paramValue(r *http.Request, name string) string {
	if header, ok := handshakeParamHeaders[name]; ok {
		if v := r.Header.Get(header); v != "" {
			return v
		}
	}
	return r.URL.Query().Get(name)
}

type CreateRoomRequest struct {
	RoomId string `json:"roomId"`
	Token  string `json:"token"`
}

type UpdateRoomTokenRequest struct {
	RoomId string `json:"roomId"`
	Token  string `json:"token"`
}

type RemoveRoomRequest struct {
	RoomId string `json:"roomId"`
}

// setJSONHeaders sets a consistent, security-conscious set of response headers:
// JSON content type, no MIME sniffing, and no caching of (credential-bearing)
// responses.
func setJSONHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
}

// writeJSONError sends a JSON-formatted error response.
// All REST API errors use this for consistent Content-Type headers.
func writeJSONError(w http.ResponseWriter, message string, statusCode int) {
	setJSONHeaders(w)
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func (rm *RoomManager) handleCreateRoomAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Check token (Server should send auth)
	clientToken := r.Header.Get("X-API-Token")
	if !rm.isAuthorized(clientToken) {
		writeJSONError(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// Bound the request body before decoding.
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req CreateRoomRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, "Incorrect JSON", http.StatusBadRequest)
		return
	}

	if !validRoomID(req.RoomId) {
		writeJSONError(w, "Missing or invalid roomId", http.StatusBadRequest)
		return
	}
	if !validToken(req.Token) {
		writeJSONError(w, "Missing or invalid token", http.StatusBadRequest)
		return
	}

	room := rm.CreateRoom(req.RoomId, req.Token)
	if room == nil {
		// CreateRoom returns nil when the room already exists with a different
		// token, meaning the caller did NOT actually create/claim it. Surface
		// that instead of falsely reporting "201 created".
		writeJSONError(w, "Room already exists with a different token", http.StatusConflict)
		return
	}

	setJSONHeaders(w)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"created": true,
		"roomId":  req.RoomId,
	})
}

func (rm *RoomManager) handleUpdateRoomTokenAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Check auth
	clientToken := r.Header.Get("X-API-Token")
	if !rm.isAuthorized(clientToken) {
		writeJSONError(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req UpdateRoomTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, "Incorrect JSON", http.StatusBadRequest)
		return
	}

	if !validRoomID(req.RoomId) {
		writeJSONError(w, "Missing or invalid roomId", http.StatusBadRequest)
		return
	}
	if !validToken(req.Token) {
		writeJSONError(w, "Missing or invalid token", http.StatusBadRequest)
		return
	}

	updated := rm.UpdateRoomToken(req.RoomId, req.Token)
	if !updated {
		writeJSONError(w, "Room not found", http.StatusNotFound)
		return
	}

	setJSONHeaders(w)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"updated": true,
		"roomId":  req.RoomId,
	})
}

func (rm *RoomManager) handleRemoveRoomAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Check auth
	clientToken := r.Header.Get("X-API-Token")
	if !rm.isAuthorized(clientToken) {
		writeJSONError(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req RemoveRoomRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, "Incorrect JSON", http.StatusBadRequest)
		return
	}

	if !validRoomID(req.RoomId) {
		writeJSONError(w, "Missing or invalid roomId", http.StatusBadRequest)
		return
	}

	removed := rm.RemoveRoom(req.RoomId)
	if !removed {
		writeJSONError(w, "Room not found", http.StatusNotFound)
		return
	}

	setJSONHeaders(w)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"removed": true,
		"roomId":  req.RoomId,
	})
}

func (rm *RoomManager) handleCheckRoomAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Check token (Server should send auth)
	clientToken := r.Header.Get("X-API-Token")
	if !rm.isAuthorized(clientToken) {
		writeJSONError(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	roomID := r.URL.Query().Get("room")
	if !validRoomID(roomID) {
		writeJSONError(w, "Missing or invalid room name", http.StatusBadRequest)
		return
	}

	exists := rm.DoesRoomExist(roomID)

	setJSONHeaders(w)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]bool{"exists": exists})
}

func handleAudioStream(rm *RoomManager, w http.ResponseWriter, r *http.Request) {
	// Get room name (header preferred, query string fallback)
	roomID := paramValue(r, "room")
	if !validRoomID(roomID) {
		log.Println("Missing or invalid room name")
		writeJSONError(w, "Missing or invalid room name", http.StatusBadRequest)
		return
	}

	// Get user id
	userId := paramValue(r, "userid")
	if !validUserID(userId) {
		log.Println("Missing or invalid userid")
		writeJSONError(w, "Missing or invalid userid", http.StatusBadRequest)
		return
	}

	// Get room token (password)
	token := paramValue(r, "token")
	if !validToken(token) {
		log.Println("Missing or invalid room token")
		writeJSONError(w, "Missing or invalid room token", http.StatusUnauthorized)
		return
	}

	// Reject a bad room/token BEFORE upgrading. Previously the upgrade happened
	// first and the error was sent as a WebSocket close frame, which let an
	// unauthenticated client consume a full connection slot (and run the
	// upgrader) just to be told "no". Validating first keeps that path to a
	// cheap JSON 401 and matches the screenshare endpoint's behavior.
	if rm.GetRoom(roomID, token) == nil {
		writeJSONError(w, "Room not found or invalid token", http.StatusUnauthorized)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Println("Upgrade error:", err)
		return
	}
	defer func() { _ = conn.Close() }()

	// Bound the size of a single inbound message so a malicious client can't
	// force a huge allocation (see maxAudioReadBytes).
	conn.SetReadLimit(maxAudioReadBytes)

	// Keep the connection alive with periodic pings AND detect half-dead peers
	// (no data + no pong within pongWait) so they are torn down rather than
	// leaked. See startHeartbeat.
	stopHeartbeat := startHeartbeat(conn)
	defer stopHeartbeat()

	// 1. Client joins the requested room
	room := rm.JoinRoom(roomID, token, userId, conn)

	if room == nil {
		// Room was removed (or token changed) between validation and join — send
		// a close frame with a meaningful message.
		_ = conn.WriteMessage(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, "Room not found or invalid token"))
		return
	}

	// If a screen share is already in progress, tell this late-joining client so
	// it can show the LIVE badge and offer a one-click watch.
	for _, pubID := range room.CurrentScreenSharePublishers() {
		room.NotifyScreenShareState(conn, "screen_share_started", pubID)
	}

	// 2. Ensure the client is removed when they disconnect
	defer rm.LeaveRoom(roomID, conn)

	// 3. Infinite loop to listen for audio chunks / WebRTC signaling
	for {
		messageType, message, err := conn.ReadMessage()
		if err != nil {
			break
		}

		// 4. Broadcast logic delegated to the Room struct (MSE fallback path).
		if messageType == websocket.BinaryMessage {
			room.Broadcast(conn, message)
			continue
		}

		// 5. Control + WebRTC signaling messages (JSON text).
		//
		//    MSE fallback: {"type":"request_keyframe","target_user_id":"N"}
		//    when a remote player's SourceBuffer fails and is rebuilt, asking us
		//    to re-send that user's cached init segment.
		//
		//    SFU (WebRTC): the frontend announces {"type":"hello","mode":"sfu"},
		//    sends its microphone as an upstream offer, answers downstream
		//    offers (one per other participant), and trickles ICE.
		if messageType == websocket.TextMessage {
			var ctrl struct {
				Type         string                  `json:"type"`
				Mode         string                  `json:"mode"`
				SDP          string                  `json:"sdp"`
				TargetUserID string                  `json:"target_userid"`
				Candidate    webrtc.ICECandidateInit `json:"candidate"`
			}
			if err := json.Unmarshal(message, &ctrl); err != nil {
				continue
			}
			switch ctrl.Type {
			case "hello":
				if validMode(ctrl.Mode) == "sfu" {
					room.EnsureVoiceSFU()
				}
			case "offer":
				if ctrl.SDP != "" {
					room.EnsureVoiceSFU()
					room.VoiceSFUHandleOffer(conn, userId, ctrl.SDP)
				}
			case "answer":
				if ctrl.SDP != "" && ctrl.TargetUserID != "" {
					room.VoiceSFUHandleAnswer(conn, ctrl.TargetUserID, ctrl.SDP)
				}
			case "ice":
				if ctrl.TargetUserID != "" {
					room.VoiceSFUHandleSubscriberICE(conn, ctrl.TargetUserID, ctrl.Candidate)
				} else {
					room.VoiceSFUHandleUpstreamICE(conn, userId, ctrl.Candidate)
				}
			case "request_keyframe":
				if ctrl.TargetUserID != "" {
					room.SendKeyframe(conn, ctrl.TargetUserID)
				}
			}
		}
	}
}

// handleHealthCheck responds with a 200 OK to indicate the server is alive.
func handleHealthCheck(w http.ResponseWriter, r *http.Request) {
	// We only want to allow GET requests here
	if r.Method != http.MethodGet {
		writeJSONError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("OK"))
}
