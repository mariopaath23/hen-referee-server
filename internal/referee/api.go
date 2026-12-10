package referee

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const APIBaseURL = "https://osu.ppy.sh/api/v2"

type APIClient struct {
	tokens *TokenManager
	client *http.Client
}

func NewAPIClient(tokens *TokenManager) *APIClient {
	return &APIClient{
		tokens: tokens,
		client: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

func (a *APIClient) GetRoom(
	ctx context.Context,
	roomID int64,
) (json.RawMessage, error) {
	if roomID <= 0 {
		return nil, fmt.Errorf("invalid room ID")
	}

	url := APIBaseURL + "/rooms/" + strconv.FormatInt(roomID, 10)

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		url,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("create room request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+a.tokens.AccessToken())
	req.Header.Set("Accept", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request room: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osu! API returned HTTP %d", resp.StatusCode)
	}

	var result json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode room response: %w", err)
	}

	return result, nil
}

func (a *APIClient) GetRoomEvents(
	ctx context.Context,
	roomID int64,
	params url.Values,
) (json.RawMessage, error) {
	if roomID <= 0 {
		return nil, fmt.Errorf("invalid room ID")
	}

	endpoint := APIBaseURL + "/rooms/" + strconv.FormatInt(roomID, 10) + "/events"

	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		endpoint,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("create room events request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+a.tokens.AccessToken())
	req.Header.Set("Accept", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request room events: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osu! API returned HTTP %d", resp.StatusCode)
	}

	var result json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode room events response: %w", err)
	}

	return result, nil
}

func ValidateRoomEventsQuery(params url.Values) error {
	for _, key := range []string{"after", "before", "limit"} {
		if len(params[key]) > 1 {
			return fmt.Errorf("%s must only be specified once", key)
		}
	}

	for _, key := range []string{"after", "before"} {
		if value := params.Get(key); value != "" {
			id, err := strconv.ParseInt(value, 10, 64)
			if err != nil || id < 0 {
				return fmt.Errorf("%s must be a non-negative integer", key)
			}
		}
	}

	if value := params.Get("limit"); value != "" {
		limit, err := strconv.Atoi(value)
		if err != nil || limit < 1 || limit > 101 {
			return fmt.Errorf("limit must be between 1 and 101")
		}
	}

	if params.Has("after") && params.Has("before") {
		return fmt.Errorf("after and before cannot be used together")
	}

	return nil
}

func (a *APIClient) GetRoomLeaderboard(
	ctx context.Context,
	roomID int64,
	params url.Values,
) (json.RawMessage, error) {
	if roomID <= 0 {
		return nil, fmt.Errorf("invalid room ID")
	}

	endpoint := APIBaseURL + "/rooms/" + strconv.FormatInt(roomID, 10) + "/leaderboard"

	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		endpoint,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("create room leaderboard request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+a.tokens.AccessToken())
	req.Header.Set("Accept", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request room leaderboard: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osu! API returned HTTP %d", resp.StatusCode)
	}

	var result json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode room leaderboard response: %w", err)
	}

	return result, nil
}

func ValidateRoomLeaderboardQuery(params url.Values) error {
	if len(params["limit"]) > 1 {
		return fmt.Errorf("limit must only be specified once")
	}

	if value := params.Get("limit"); value != "" {
		limit, err := strconv.Atoi(value)
		if err != nil || limit < 1 || limit > 50 {
			return fmt.Errorf("limit must be between 1 and 50")
		}
	}

	return nil
}

func (a *APIClient) GetPlaylistItemScores(
	ctx context.Context,
	roomID int64,
	playlistID int64,
	params url.Values,
) (json.RawMessage, error) {
	if roomID <= 0 {
		return nil, fmt.Errorf("invalid room ID")
	}

	if playlistID <= 0 {
		return nil, fmt.Errorf("invalid playlist ID")
	}

	endpoint := APIBaseURL +
		"/rooms/" + strconv.FormatInt(roomID, 10) +
		"/playlist/" + strconv.FormatInt(playlistID, 10) +
		"/scores"

	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		endpoint,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("create playlist scores request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+a.tokens.AccessToken())
	req.Header.Set("Accept", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request playlist scores: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osu! API returned HTTP %d", resp.StatusCode)
	}

	var result json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode playlist scores response: %w", err)
	}

	return result, nil
}

func ValidatePlaylistItemScoresQuery(params url.Values) error {
	for _, key := range []string{"limit", "sort", "cursor_string"} {
		if len(params[key]) > 1 {
			return fmt.Errorf("%s must only be specified once", key)
		}
	}

	if value := params.Get("limit"); value != "" {
		limit, err := strconv.Atoi(value)
		if err != nil || limit < 1 || limit > 50 {
			return fmt.Errorf("limit must be between 1 and 50")
		}
	}

	if value := params.Get("sort"); value != "" {
		if value != "score_asc" && value != "score_desc" {
			return fmt.Errorf("sort must be either score_asc or score_desc")
		}
	}

	return nil
}

func (a *APIClient) ListRooms(
	ctx context.Context,
	params url.Values,
) (json.RawMessage, error) {
	endpoint := APIBaseURL + "/rooms"

	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		endpoint,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("create rooms request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+a.tokens.AccessToken())
	req.Header.Set("Accept", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request rooms: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osu! API returned HTTP %d", resp.StatusCode)
	}

	var result json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode rooms response: %w", err)
	}

	return result, nil
}

func ValidateRoomQuery(params url.Values) error {
	if limit := params.Get("limit"); limit != "" {
		value, err := strconv.Atoi(limit)
		if err != nil || value <= 0 {
			return fmt.Errorf("limit must be a positive integer")
		}
	}

	if mode := params.Get("mode"); mode != "" {
		switch mode {
		case "active", "all", "ended", "participated", "owned":
		default:
			return fmt.Errorf("invalid room mode")
		}
	}

	if sort := params.Get("sort"); sort != "" {
		switch sort {
		case "ended", "created":
		default:
			return fmt.Errorf("invalid room sort")
		}
	}

	if group := params.Get("type_group"); group != "" {
		switch group {
		case "playlists", "realtime":
		default:
			return fmt.Errorf("invalid room type_group")
		}
	}

	if len(params["season_id"]) > 1 {
		return fmt.Errorf("season_id must only be specified once")
	}

	return nil
}
