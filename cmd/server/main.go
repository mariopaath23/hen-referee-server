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
	"sync"
	"syscall"
	"time"

	"github.com/mariopaath23/hen-referee-server/internal/referee"
	"github.com/philippseith/signalr"
)

type App struct {
	mu          sync.RWMutex
	client      signalr.Client
	api         *referee.APIClient
	broadcaster *referee.Broadcaster
}

func (a *App) setClient(client signalr.Client) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.client = client
}

func (a *App) getClient() signalr.Client {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.client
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
	client := a.getClient()
	connected := client != nil &&
		client.State() == signalr.ClientConnected

	w.Header().Set("Content-Type", "application/json")

	if !connected {
		w.WriteHeader(http.StatusServiceUnavailable)
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"service":   "sba-osu-referee-service",
		"connected": connected,
	})
}

func requiredEnv(key string) string {
	value := os.Getenv(key)
	if value == "" {
		log.Fatalf("Missing required environment variable: %s", key)
	}
	return value
}

// Referee Operations
func (a *App) createRoom(w http.ResponseWriter, r *http.Request) {
	var request referee.MakeRoomRequest

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "Invalid JSON request", http.StatusBadRequest)
		return
	}

	client := a.getClient()

	room, err := referee.CreateRoom(r.Context(), client, request)
	if err != nil {
		log.Printf("Room creation failed: %v", err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)

	_ = json.NewEncoder(w).Encode(room)

	log.Printf(
		"Room created successfully: room_id=%d name=%q",
		room.RoomID,
		room.Name,
	)
}

func (a *App) getRoom(w http.ResponseWriter, r *http.Request) {
	roomID, err := strconv.ParseInt(r.PathValue("roomID"), 10, 64)
	if err != nil || roomID <= 0 {
		http.Error(w, "Invalid room ID", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	room, err := a.api.GetRoom(ctx, roomID)
	if err != nil {
		log.Printf("Room retrieval failed: room_id=%d error=%v", roomID, err)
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

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	events, err := a.api.GetRoomEvents(ctx, roomID, params)
	if err != nil {
		log.Printf("get room events: %v", err)
		http.Error(w, "failed to retrieve room events", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	if _, err := w.Write(events); err != nil {
		log.Printf("write room events response: %v", err)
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

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	result, err := a.api.GetRoomLeaderboard(ctx, roomID, params)
	if err != nil {
		log.Printf("Failed to retrieve room leaderboard: %v", err)
		http.Error(w, "failed to retrieve room leaderboard", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	if _, err := w.Write(result); err != nil {
		log.Printf("Failed to write room leaderboard response: %v", err)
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

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	result, err := a.api.GetPlaylistItemScores(
		ctx,
		roomID,
		playlistID,
		params,
	)
	if err != nil {
		log.Printf("Failed to retrieve playlist item scores: %v", err)
		http.Error(w, "failed to retrieve playlist item scores", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	if _, err := w.Write(result); err != nil {
		log.Printf("Failed to write playlist item scores response: %v", err)
	}
}

func (a *App) listRooms(w http.ResponseWriter, r *http.Request) {
	params := r.URL.Query()

	if err := referee.ValidateRoomQuery(params); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	rooms, err := a.api.ListRooms(ctx, params)
	if err != nil {
		log.Printf("Room listing failed: %v", err)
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

	room, err := referee.JoinRoom(r.Context(), a.getClient(), roomID)
	if err != nil {
		log.Printf("Room join failed: room_id=%d error=%v", roomID, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(room)

	log.Printf("Joined room successfully: room_id=%d", room.RoomID)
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

	err = referee.InvitePlayer(
		r.Context(),
		a.getClient(),
		roomID,
		request.UserID,
	)
	if err != nil {
		log.Printf(
			"Player invitation failed: room_id=%d user_id=%d error=%v",
			roomID,
			request.UserID,
			err,
		)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	log.Printf(
		"Player invited successfully: room_id=%d user_id=%d",
		roomID,
		request.UserID,
	)

	w.WriteHeader(http.StatusNoContent)
}

func (a *App) closeRoom(w http.ResponseWriter, r *http.Request) {
	roomID, err := strconv.ParseInt(r.PathValue("roomID"), 10, 64)
	if err != nil || roomID <= 0 {
		http.Error(w, "Invalid room ID", http.StatusBadRequest)
		return
	}

	client := a.getClient()

	if client == nil || client.State() != signalr.ClientConnected {
		http.Error(w, "Referee Hub is not connected", http.StatusServiceUnavailable)
		return
	}

	if err := referee.CloseRoom(r.Context(), client, roomID); err != nil {
		log.Printf("Closing room failed: room_id=%d error=%v", roomID, err)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	log.Printf("Closing room requested successfully: room_id=%d", roomID)
	w.WriteHeader(http.StatusNoContent)
}

func main() {
	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	clientID := requiredEnv("OSU_REFEREE_CLIENT_ID")
	clientSecret := requiredEnv("OSU_REFEREE_CLIENT_SECRET")
	redirectURI := requiredEnv("OSU_REFEREE_REDIRECT_URI")

	ownerID, err := referee.ParseOwnerID(
		requiredEnv("OSU_REFEREE_OWNER_ID"),
	)
	if err != nil {
		log.Fatal(err)
	}

	apiKey := requiredEnv("REFEREE_API_KEY")
	identitySecret := requiredEnv("IDENTITY_SIGNING_SECRET")

	tokens := referee.NewTokenManager(
		clientID,
		clientSecret,
		ownerID,
		redirectURI,
	)

	oauth := referee.NewOAuthHandler(
		tokens,
		clientID,
		redirectURI,
	)

	broadcaster := referee.NewBroadcaster()

	redisClient, err := referee.NewRedisClientFromEnv()
	if err != nil {
		log.Fatalf("Could not initialize Redis client: %v", err)
	}

	if err := redisClient.Ping(ctx); err != nil {
		log.Fatalf("Could not connect to Redis: %v", err)
	}

	encryptionKey := requiredEnv("CHAT_OAUTH_ENCRYPTION_KEY")

	chatOAuthApps, err := referee.NewChatOAuthAppStore(
		redisClient,
		encryptionKey,
	)
	if err != nil {
		log.Fatalf("Could not initialize chat OAuth app store: %v", err)
	}

	chatOAuthTokens, err := referee.NewChatOAuthTokenStore(
		redisClient,
		encryptionKey,
	)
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
		api:         referee.NewAPIClient(tokens),
		broadcaster: broadcaster,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", app.health)
	mux.HandleFunc("GET /readyz", app.readiness)
	mux.HandleFunc("GET /oauth/authorize", oauth.Authorize)
	mux.HandleFunc("GET /oauth/callback", oauth.Callback)

	// Referee endpoints require API Key
	auth := func(handler http.Handler) http.Handler {
		return referee.APIKeyMiddleware(apiKey, handler)
	}

	identity := func(handler http.Handler) http.Handler {
		return referee.IdentityMiddleware(identitySecret, handler)
	}

	chatAuth := func(handler http.Handler) http.Handler {
		return auth(identity(handler))
	}

	// Referee Endpoints
	mux.Handle("POST /rooms", auth(http.HandlerFunc(app.createRoom)))
	mux.Handle("POST /rooms/{roomID}/join", auth(http.HandlerFunc(app.joinRoom)))
	mux.Handle(
		"POST /rooms/{roomID}/invite",
		auth(http.HandlerFunc(app.invitePlayer)),
	)
	mux.Handle(
		"POST /chat/send",
		chatAuth(http.HandlerFunc(chatOAuthHandler.SendMessage)),
	)

	mux.Handle("GET /rooms", auth(http.HandlerFunc(app.listRooms)))
	mux.Handle("GET /rooms/{roomID}", auth(http.HandlerFunc(app.getRoom)))
	mux.Handle("GET /rooms/{roomID}/events", auth(http.HandlerFunc(app.handleGetRoomEvents)))
	mux.Handle("GET /rooms/{roomID}/leaderboard", auth(http.HandlerFunc(app.handleGetRoomLeaderboard)))
	mux.Handle(
		"GET /rooms/{roomID}/playlist/{playlistID}/scores",
		auth(http.HandlerFunc(app.handleGetPlaylistItemScores)),
	)
	mux.Handle(
		"GET /event/stream",
		auth(http.HandlerFunc(app.broadcaster.ServeSSE)),
	)
	mux.HandleFunc("GET /chat/oauth/callback", chatOAuthHandler.Callback)
	mux.Handle("GET /chat/oauth/authorize",
		chatAuth(http.HandlerFunc(chatOAuthHandler.Authorize)),
	)
	mux.Handle("GET /chat/oauth/status",
		chatAuth(http.HandlerFunc(chatOAuthHandler.Status)),
	)

	mux.Handle("PUT /chat/oauth/app",
		chatAuth(http.HandlerFunc(chatOAuthHandler.SaveApp)),
	)

	mux.Handle(
		"DELETE /rooms/{roomID}",
		auth(http.HandlerFunc(app.closeRoom)),
	)
	mux.Handle("DELETE /chat/oauth",
		chatAuth(http.HandlerFunc(chatOAuthHandler.Delete)),
	)

	port := os.Getenv("PORT")
	if port == "" {
		port = "3001"
	}

	allowedOrigins := strings.Split(
		os.Getenv("CORS_ALLOWED_ORIGINS"),
		",",
	)

	server := &http.Server{
		Addr:              ":" + port,
		Handler:           referee.CORSMiddleware(allowedOrigins, mux),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("HTTP server listening on :%s", port)

		if err := server.ListenAndServe(); err != nil &&
			err != http.ErrServerClosed {
			log.Printf("HTTP server error: %v", err)
			stop()
		}
	}()

	go tokens.RunRefreshLoop(ctx)

	// Wait for OAuth authorization before creating the SignalR client.
	go func() {
		if err := tokens.WaitForToken(ctx); err != nil {
			return
		}

		log.Println("osu! account authorized. Starting Referee Hub connection...")

		client, err := referee.Connect(ctx, tokens, app.broadcaster)
		if err != nil {
			log.Printf("Could not create Referee Hub client: %v", err)
			return
		}

		app.setClient(client)
		log.Println("Referee Hub client started; waiting for connection...")
	}()

	log.Println("Open http://localhost:" + strconv.Itoa(mustPort(port)) + "/oauth/authorize to authorize osu!")

	<-ctx.Done()

	if client := app.getClient(); client != nil {
		client.Stop()
	}

	shutdownCtx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("HTTP shutdown error: %v", err)
	}

	log.Println("Referee service stopped")
}

func mustPort(value string) int {
	port, err := strconv.Atoi(value)
	if err != nil {
		return 3001
	}
	return port
}
