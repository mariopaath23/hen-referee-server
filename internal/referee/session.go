package referee

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/philippseith/signalr"
)

type RefereeSession struct {
	UserID      int64
	Tokens      *TokenManager
	API         *APIClient
	Broadcaster *Broadcaster

	ctx    context.Context
	cancel context.CancelFunc

	mu             sync.Mutex
	client         signalr.Client
	refreshStarted bool
}

func (s *RefereeSession) StartConnection() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.client != nil {
		return nil
	}

	if s.Tokens.AccessToken() == "" {
		return errors.New("referee account has not been authorized")
	}

	client, err := Connect(s.ctx, s.Tokens, s.Broadcaster)
	if err != nil {
		return fmt.Errorf("start referee connection: %w", err)
	}

	s.client = client

	if !s.refreshStarted {
		s.refreshStarted = true
		go s.Tokens.RunRefreshLoop(s.ctx)
	}

	return nil
}

func (s *RefereeSession) Reconnect() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.client != nil {
		s.client.Stop()
		s.client = nil
	}

	if s.Tokens.AccessToken() == "" {
		return errors.New("referee account has not been authorized")
	}

	client, err := Connect(s.ctx, s.Tokens, s.Broadcaster)
	if err != nil {
		return fmt.Errorf("restart referee connection: %w", err)
	}

	s.client = client

	if !s.refreshStarted {
		s.refreshStarted = true
		go s.Tokens.RunRefreshLoop(s.ctx)
	}

	return nil
}

func (s *RefereeSession) Client() signalr.Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.client
}

func (s *RefereeSession) Stop() {
	s.cancel()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.client != nil {
		s.client.Stop()
		s.client = nil
	}
}

type SessionManager struct {
	redirectURI string
	store       *RefereeOAuthTokenStore
	apps        *RefereeOAuthAppStore

	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	sessions map[int64]*RefereeSession
}

func NewSessionManager(
	ctx context.Context,
	redirectURI string,
	store *RefereeOAuthTokenStore,
	apps *RefereeOAuthAppStore,
) (*SessionManager, error) {
	if redirectURI == "" {
		return nil, errors.New("referee OAuth redirect URI is required")
	}
	if store == nil {
		return nil, errors.New("referee OAuth token store is required")
	}
	if apps == nil {
		return nil, errors.New("referee OAuth app store is required")
	}

	sessionCtx, cancel := context.WithCancel(ctx)

	return &SessionManager{
		redirectURI: redirectURI,
		store:       store,
		apps:        apps,
		ctx:         sessionCtx,
		cancel:      cancel,
		sessions:    make(map[int64]*RefereeSession),
	}, nil
}

func (m *SessionManager) Get(userID int64) (*RefereeSession, error) {
	if userID <= 0 {
		return nil, errors.New("invalid referee user ID")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if session, exists := m.sessions[userID]; exists {
		return session, nil
	}

	credentials, err := m.apps.Get(m.ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("get referee OAuth credentials: %w", err)
	}

	tokens, err := NewPersistentTokenManager(
		m.ctx,
		credentials.ClientID,
		credentials.ClientSecret,
		userID,
		m.redirectURI,
		m.store,
	)
	if err != nil {
		return nil, err
	}

	sessionCtx, cancel := context.WithCancel(m.ctx)

	session := &RefereeSession{
		UserID:      userID,
		Tokens:      tokens,
		API:         NewAPIClient(tokens),
		Broadcaster: NewBroadcaster(),
		ctx:         sessionCtx,
		cancel:      cancel,
	}

	m.sessions[userID] = session

	if tokens.AccessToken() != "" {
		if err := session.StartConnection(); err != nil {
			// Keep the session so the caller can retry the connection.
			return session, fmt.Errorf("restore referee connection: %w", err)
		}
	}

	return session, nil
}

func (m *SessionManager) Remove(userID int64) {
	m.mu.Lock()
	session := m.sessions[userID]
	delete(m.sessions, userID)
	m.mu.Unlock()

	if session != nil {
		session.Stop()
	}
}

func (m *SessionManager) Close() {
	m.cancel()

	m.mu.Lock()
	sessions := make([]*RefereeSession, 0, len(m.sessions))
	for _, session := range m.sessions {
		sessions = append(sessions, session)
	}
	m.sessions = make(map[int64]*RefereeSession)
	m.mu.Unlock()

	for _, session := range sessions {
		session.Stop()
	}
}
