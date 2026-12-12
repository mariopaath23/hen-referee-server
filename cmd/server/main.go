package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mariopaath23/hen-referee-server/internal/referee"
	"github.com/philippseith/signalr"
)

type App struct {
	sessions *referee.SessionManager
	apps     *referee.RefereeOAuthAppStore
	tokens   *referee.RefereeOAuthTokenStore
}

func (a *App) userSession(w http.ResponseWriter, r *http.Request) (*referee.RefereeSession, bool) {
	userID, ok := referee.IdentityFromContext(r.Context())
	if !ok || userID <= 0 {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return nil, false
	}

	session, err := a.sessions.Get(userID)
	if session == nil {
		log.Printf("Could not initialize referee session for user %d: %v", userID, err)
		http.Error(w, "Could not initialize referee session", http.StatusServiceUnavailable)
		return nil, false
	}

	// A restored SignalR connection may fail while the user's REST API
	// session is still usable. Hub-dependent handlers check connectivity.
	if err != nil {
		log.Printf("Referee session initialization warning for user %d: %v", userID, err)
	}

	return session, true
}

func (a *App) hubSession(w http.ResponseWriter, r *http.Request) (*referee.RefereeSession, signalr.Client, bool) {
	session, ok := a.userSession(w, r)
	if !ok {
		return nil, nil, false
	}

	client := session.Client()
	if client == nil || client.State() != signalr.ClientConnected {
		if err := session.Reconnect(); err != nil {
			log.Printf("Referee Hub connection unavailable for user %d: %v", session.UserID, err)
			http.Error(w, "Referee Hub is not connected", http.StatusServiceUnavailable)
			return nil, nil, false
		}
		client = session.Client()
	}

	if client == nil || client.State() != signalr.ClientConnected {
		http.Error(w, "Referee Hub is not connected", http.StatusServiceUnavailable)
		return nil, nil, false
	}

	return session, client, true
}

func (a *App) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":    "ok",
		"service":   "sba-osu-referee-service",
		"timestamp": time.Now().UTC(),
	})
}

func (a *App) readiness(w http.ResponseWriter, r *http.Request) {
	session, ok := a.userSession(w, r)
	if !ok {
		return
	}

	client := session.Client()
	connected := client != nil && client.State() == signalr.ClientConnected

	w.Header().Set("Content-Type", "application/json")
	if !connected {
		w.WriteHeader(http.StatusServiceUnavailable)
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"service":   "sba-osu-referee-service",
		"connected": connected,
		"user_id":   session.UserID,
	})
}

func requiredEnv(key string) string {
	value := os.Getenv(key)
	if value == "" {
		log.Fatalf("Missing required environment variable: %s", key)
	}
	return value
}

func (a *App) saveRefereeOAuthApp(w http.ResponseWriter, r *http.Request) {
	userID, ok := referee.IdentityFromContext(r.Context())
	if !ok || userID <= 0 {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 8192)

	var request struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&request); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	request.ClientID = strings.TrimSpace(request.ClientID)

	clientID, err := strconv.ParseInt(request.ClientID, 10, 64)
	if err != nil || clientID <= 0 {
		http.Error(w, "Invalid osu! OAuth Client ID", http.StatusBadRequest)
		return
	}

	if strings.TrimSpace(request.ClientSecret) == "" {
		http.Error(w, "OAuth Client Secret is required", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	err = a.apps.Save(ctx, userID, referee.RefereeOAuthCredentials{
		ClientID:     request.ClientID,
		ClientSecret: request.ClientSecret,
	})
	if err != nil {
		log.Printf("Could not save referee OAuth app for user %d: %v", userID, err)
		http.Error(w, "Could not save referee OAuth application", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status": "saved",
	})
}

func (a *App) deleteRefereeOAuthApp(w http.ResponseWriter, r *http.Request) {
	userID, ok := referee.IdentityFromContext(r.Context())
	if !ok || userID <= 0 {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	// Stop the active connection and remove the in-memory session.
	a.sessions.Remove(userID)

	// Delete stored tokens first.
	if err := a.tokens.Delete(ctx, userID); err != nil {
		log.Printf("Could not delete referee OAuth tokens for user %d: %v", userID, err)
		http.Error(w, "Could not delete referee OAuth tokens", http.StatusInternalServerError)
		return
	}

	// Delete the encrypted OAuth application credentials.
	if err := a.apps.Delete(ctx, userID); err != nil {
		log.Printf("Could not delete referee OAuth app for user %d: %v", userID, err)
		http.Error(w, "Could not delete referee OAuth application", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// Referee Operations

func (a *App) createRoom(w http.ResponseWriter, r *http.Request) {
	var request referee.MakeRoomRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "Invalid JSON request", http.StatusBadRequest)
		return
	}

	session, client, ok := a.hubSession(w, r)
	if !ok {
		return
	}

	room, err := referee.CreateRoom(r.Context(), client, request)
	if err != nil {
		log.Printf("Room creation failed for user %d: %v", session.UserID, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(room)

	log.Printf("Room created: user_id=%d room_id=%d name=%q", session.UserID, room.RoomID, room.Name)
}

func (a *App) getRoom(w http.ResponseWriter, r *http.Request) {
	roomID, err := strconv.ParseInt(r.PathValue("roomID"), 10, 64)
	if err != nil || roomID <= 0 {
		http.Error(w, "Invalid room ID", http.StatusBadRequest)
		return
	}

	session, ok := a.userSession(w, r)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	room, err := session.API.GetRoom(ctx, roomID)
	if err != nil {
		log.Printf("Room retrieval failed: user_id=%d room_id=%d error=%v", session.UserID, roomID, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(room)
}

func (a *App) handleGetRoomEvents(w http.ResponseWriter, r *http.Request) {
	params := r.URL.Query()
	if err := referee.ValidateRoomEventsQuery(params); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	roomID, err := strconv.ParseInt(r.PathValue("roomID"), 10, 64)
	if err != nil || roomID <= 0 {
		http.Error(w, "invalid room ID", http.StatusBadRequest)
		return
	}

	session, ok := a.userSession(w, r)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	events, err := session.API.GetRoomEvents(ctx, roomID, params)
	if err != nil {
		log.Printf("Get room events failed for user %d: %v", session.UserID, err)
		http.Error(w, "failed to retrieve room events", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(events); err != nil {
		log.Printf("Write room events response: %v", err)
	}
}

func (a *App) handleGetRoomLeaderboard(w http.ResponseWriter, r *http.Request) {
	roomID, err := strconv.ParseInt(r.PathValue("roomID"), 10, 64)
	if err != nil || roomID <= 0 {
		http.Error(w, "invalid room ID", http.StatusBadRequest)
		return
	}

	params := r.URL.Query()
	if err := referee.ValidateRoomLeaderboardQuery(params); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	session, ok := a.userSession(w, r)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	result, err := session.API.GetRoomLeaderboard(ctx, roomID, params)
	if err != nil {
		log.Printf("Get room leaderboard failed for user %d: %v", session.UserID, err)
		http.Error(w, "failed to retrieve room leaderboard", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(result); err != nil {
		log.Printf("Write room leaderboard response: %v", err)
	}
}

func (a *App) handleGetPlaylistItemScores(w http.ResponseWriter, r *http.Request) {
	roomID, err := strconv.ParseInt(r.PathValue("roomID"), 10, 64)
	if err != nil || roomID <= 0 {
		http.Error(w, "invalid room ID", http.StatusBadRequest)
		return
	}

	playlistID, err := strconv.ParseInt(r.PathValue("playlistID"), 10, 64)
	if err != nil || playlistID <= 0 {
		http.Error(w, "invalid playlist ID", http.StatusBadRequest)
		return
	}

	params := r.URL.Query()
	if err := referee.ValidatePlaylistItemScoresQuery(params); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	session, ok := a.userSession(w, r)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	result, err := session.API.GetPlaylistItemScores(ctx, roomID, playlistID, params)
	if err != nil {
		log.Printf("Get playlist item scores failed for user %d: %v", session.UserID, err)
		http.Error(w, "failed to retrieve playlist item scores", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(result); err != nil {
		log.Printf("Write playlist item scores response: %v", err)
	}
}

func (a *App) listRooms(w http.ResponseWriter, r *http.Request) {
	params := r.URL.Query()
	if err := referee.ValidateRoomQuery(params); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	session, ok := a.userSession(w, r)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	rooms, err := session.API.ListRooms(ctx, params)
	if err != nil {
		log.Printf("Room listing failed for user %d: %v", session.UserID, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(rooms)
}

func (a *App) joinRoom(w http.ResponseWriter, r *http.Request) {
	roomID, err := strconv.ParseInt(r.PathValue("roomID"), 10, 64)
	if err != nil || roomID <= 0 {
		http.Error(w, "Invalid room ID", http.StatusBadRequest)
		return
	}

	session, client, ok := a.hubSession(w, r)
	if !ok {
		return
	}

	room, err := referee.JoinRoom(r.Context(), client, roomID)
	if err != nil {
		log.Printf("Room join failed: user_id=%d room_id=%d error=%v", session.UserID, roomID, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(room)
	log.Printf("User %d joined room %d", session.UserID, room.RoomID)
}

func (a *App) invitePlayer(w http.ResponseWriter, r *http.Request) {
	roomID, err := strconv.ParseInt(r.PathValue("roomID"), 10, 64)
	if err != nil || roomID <= 0 {
		http.Error(w, "Invalid room ID", http.StatusBadRequest)
		return
	}

	var request struct {
		UserID int `json:"user_id"`
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&request); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	if request.UserID <= 0 {
		http.Error(w, "Invalid user ID", http.StatusBadRequest)
		return
	}

	session, client, ok := a.hubSession(w, r)
	if !ok {
		return
	}

	err = referee.InvitePlayer(r.Context(), client, roomID, request.UserID)
	if err != nil {
		log.Printf("Player invitation failed: user_id=%d room_id=%d target_user_id=%d error=%v",
			session.UserID, roomID, request.UserID, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	log.Printf("Player invited: user_id=%d room_id=%d target_user_id=%d",
		session.UserID, roomID, request.UserID)
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) closeRoom(w http.ResponseWriter, r *http.Request) {
	roomID, err := strconv.ParseInt(r.PathValue("roomID"), 10, 64)
	if err != nil || roomID <= 0 {
		http.Error(w, "Invalid room ID", http.StatusBadRequest)
		return
	}

	session, client, ok := a.hubSession(w, r)
	if !ok {
		return
	}

	if err := referee.CloseRoom(r.Context(), client, roomID); err != nil {
		log.Printf("Closing room failed: user_id=%d room_id=%d error=%v", session.UserID, roomID, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	log.Printf("Closing room requested: user_id=%d room_id=%d", session.UserID, roomID)
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) eventStream(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.hubSession(w, r)
	if !ok {
		return
	}
	session.Broadcaster.ServeSSE(w, r)
}

func main() {
	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	redirectURI := requiredEnv("OSU_REFEREE_REDIRECT_URI")
	apiKey := requiredEnv("REFEREE_API_KEY")
	identitySecret := requiredEnv("IDENTITY_SIGNING_SECRET")
	encryptionKey := requiredEnv("CHAT_OAUTH_ENCRYPTION_KEY")

	redisClient, err := referee.NewRedisClientFromEnv()
	if err != nil {
		log.Fatalf("Could not initialize Redis client: %v", err)
	}
	if err := redisClient.Ping(ctx); err != nil {
		log.Fatalf("Could not connect to Redis: %v", err)
	}

	refereeTokens, err := referee.NewRefereeOAuthTokenStore(redisClient, encryptionKey)
	if err != nil {
		log.Fatalf("Could not initialize referee OAuth token store: %v", err)
	}

	refereeStates, err := referee.NewRefereeOAuthStateStore(redisClient)
	if err != nil {
		log.Fatalf("Could not initialize referee OAuth state store: %v", err)
	}

	refereeApps, err := referee.NewRefereeOAuthAppStore(redisClient, encryptionKey)
	if err != nil {
		log.Fatalf("Could not initialize referee OAuth app store: %v", err)
	}

	sessions, err := referee.NewSessionManager(
		ctx,
		redirectURI,
		refereeTokens,
		refereeApps,
	)
	if err != nil {
		log.Fatalf("Could not initialize referee sessions: %v", err)
	}

	oauthHandler, err := referee.NewRefereeOAuthHandler(
		sessions,
		refereeStates,
		refereeApps,
		redirectURI,
	)
	if err != nil {
		log.Fatalf("Could not initialize referee OAuth handler: %v", err)
	}

	// Existing dedicated Chat OAuth remains separate.
	chatOAuthApps, err := referee.NewChatOAuthAppStore(redisClient, encryptionKey)
	if err != nil {
		log.Fatalf("Could not initialize chat OAuth app store: %v", err)
	}

	chatOAuthTokens, err := referee.NewChatOAuthTokenStore(redisClient, encryptionKey)
	if err != nil {
		log.Fatalf("Could not initialize chat OAuth token store: %v", err)
	}

	chatOAuthStates, err := referee.NewChatOAuthStateStore(redisClient)
	if err != nil {
		log.Fatalf("Could not initialize chat OAuth state store: %v", err)
	}

	chatOAuthHandler, err := referee.NewChatOAuthHandler(
		chatOAuthApps,
		chatOAuthTokens,
		chatOAuthStates,
		requiredEnv("CHAT_OAUTH_REDIRECT_URI"),
		requiredEnv("CHAT_OAUTH_FRONTEND_URL"),
	)
	if err != nil {
		log.Fatalf("Could not initialize chat OAuth handler: %v", err)
	}

	app := &App{
		sessions: sessions,
		apps:     refereeApps,
		tokens:   refereeTokens,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", app.health)

	// Referee endpoints require both the API key and the signed website identity.
	auth := func(handler http.Handler) http.Handler {
		return referee.APIKeyMiddleware(apiKey, handler)
	}
	identity := func(handler http.Handler) http.Handler {
		return referee.IdentityMiddleware(identitySecret, handler)
	}
	refereeAuth := func(handler http.Handler) http.Handler {
		return auth(identity(handler))
	}
	chatAuth := refereeAuth

	mux.Handle("GET /readyz", refereeAuth(http.HandlerFunc(app.readiness)))
	mux.Handle("GET /oauth/authorize", refereeAuth(http.HandlerFunc(oauthHandler.Authorize)))
	mux.HandleFunc("GET /oauth/callback", oauthHandler.Callback)

	mux.Handle("POST /rooms", refereeAuth(http.HandlerFunc(app.createRoom)))
	mux.Handle("POST /rooms/{roomID}/join", refereeAuth(http.HandlerFunc(app.joinRoom)))
	mux.Handle("POST /rooms/{roomID}/invite", refereeAuth(http.HandlerFunc(app.invitePlayer)))
	mux.Handle("DELETE /rooms/{roomID}", refereeAuth(http.HandlerFunc(app.closeRoom)))

	mux.Handle("GET /rooms", refereeAuth(http.HandlerFunc(app.listRooms)))
	mux.Handle("GET /rooms/{roomID}", refereeAuth(http.HandlerFunc(app.getRoom)))
	mux.Handle("GET /rooms/{roomID}/events", refereeAuth(http.HandlerFunc(app.handleGetRoomEvents)))
	mux.Handle("GET /rooms/{roomID}/leaderboard", refereeAuth(http.HandlerFunc(app.handleGetRoomLeaderboard)))
	mux.Handle(
		"GET /rooms/{roomID}/playlist/{playlistID}/scores",
		refereeAuth(http.HandlerFunc(app.handleGetPlaylistItemScores)),
	)
	mux.Handle("GET /event/stream", refereeAuth(http.HandlerFunc(app.eventStream)))

	mux.Handle("PUT /oauth/app", refereeAuth(http.HandlerFunc(app.saveRefereeOAuthApp)))
	mux.Handle("DELETE /oauth/app", refereeAuth(http.HandlerFunc(app.deleteRefereeOAuthApp)))

	// Existing dedicated Chat OAuth routes.
	mux.HandleFunc("GET /chat/oauth/callback", chatOAuthHandler.Callback)
	mux.Handle("GET /chat/oauth/authorize", chatAuth(http.HandlerFunc(chatOAuthHandler.Authorize)))
	mux.Handle("GET /chat/oauth/status", chatAuth(http.HandlerFunc(chatOAuthHandler.Status)))
	mux.Handle("PUT /chat/oauth/app", chatAuth(http.HandlerFunc(chatOAuthHandler.SaveApp)))
	mux.Handle("DELETE /chat/oauth", chatAuth(http.HandlerFunc(chatOAuthHandler.Delete)))
	mux.Handle("POST /chat/send", chatAuth(http.HandlerFunc(chatOAuthHandler.SendMessage)))

	port := os.Getenv("PORT")
	if port == "" {
		port = "3001"
	}

	allowedOrigins := strings.Split(os.Getenv("CORS_ALLOWED_ORIGINS"), ",")
	server := &http.Server{
		Addr:              ":" + port,
		Handler:           referee.CORSMiddleware(allowedOrigins, mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("HTTP server listening on :%s", port)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTP server error: %v", err)
			stop()
		}
	}()

	log.Println("Referee service started; OAuth authorization is available through the website.")

	<-ctx.Done()

	sessions.Close()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("HTTP shutdown error: %v", err)
	}

	log.Println("Referee service stopped")
}
