package referee

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/philippseith/signalr"
)

type MakeRoomRequest struct {
	RulesetID       int    `json:"ruleset_id"`
	BeatmapID       int    `json:"beatmap_id"`
	Name            string `json:"name"`
	Type            string `json:"type"`
	QueueMode       string `json:"queue_mode"`
	MaxParticipants int    `json:"max_participants"`
}

type RoomJoinedResponse struct {
	RoomID          int64  `json:"room_id"`
	ChatChannelID   int    `json:"chat_channel_id"`
	Name            string `json:"name"`
	Password        string `json:"password"`
	MaxParticipants int    `json:"max_participants"`

	Players  json.RawMessage `json:"players"`
	State    json.RawMessage `json:"state"`
	Playlist json.RawMessage `json:"playlist"`
	Referees json.RawMessage `json:"referees"`
}

func CreateRoom(
	ctx context.Context,
	client signalr.Client,
	request MakeRoomRequest,
) (*RoomJoinedResponse, error) {
	if client == nil || client.State() != signalr.ClientConnected {
		return nil, fmt.Errorf("referee hub is not connected")
	}

	if request.Name == "" {
		return nil, fmt.Errorf("room name is required")
	}

	if request.BeatmapID <= 0 {
		return nil, fmt.Errorf("a valid beatmap ID is required")
	}

	if request.RulesetID < 0 || request.RulesetID > 3 {
		return nil, fmt.Errorf("ruleset_id must be between 0 and 3")
	}

	if request.Type != "head_to_head" && request.Type != "team_versus" {
		return nil, fmt.Errorf("type must be head_to_head or team_versus")
	}

	if request.QueueMode != "host_only" &&
		request.QueueMode != "all_players" &&
		request.QueueMode != "all_players_round_robin" {
		return nil, fmt.Errorf("invalid queue_mode")
	}

	if request.MaxParticipants < 2 || request.MaxParticipants > 16 {
		return nil, fmt.Errorf("max_participants must be between 2 and 16")
	}

	invokeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	resultChannel := client.Invoke("MakeRoom", request)

	select {
	case result := <-resultChannel:
		if result.Error != nil {
			return nil, fmt.Errorf("MakeRoom invocation failed: %w", result.Error)
		}

		payload, err := json.Marshal(result.Value)
		if err != nil {
			return nil, fmt.Errorf("encode MakeRoom response: %w", err)
		}

		var room RoomJoinedResponse
		if err := json.Unmarshal(payload, &room); err != nil {
			return nil, fmt.Errorf("decode MakeRoom response: %w", err)
		}

		if room.RoomID == 0 {
			return nil, fmt.Errorf("MakeRoom returned an empty room ID")
		}

		return &room, nil

	case <-invokeCtx.Done():
		return nil, fmt.Errorf("MakeRoom invocation timed out: %w", invokeCtx.Err())
	}
}

func JoinRoom(
	ctx context.Context,
	client signalr.Client,
	roomID int64,
) (*RoomJoinedResponse, error) {
	if client == nil || client.State() != signalr.ClientConnected {
		return nil, fmt.Errorf("referee hub is not connected")
	}

	if roomID <= 0 {
		return nil, fmt.Errorf("invalid room ID")
	}

	invokeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	resultChannel := client.Invoke("JoinRoom", roomID)

	select {
	case result := <-resultChannel:
		if result.Error != nil {
			return nil, fmt.Errorf("JoinRoom invocation failed: %w", result.Error)
		}

		payload, err := json.Marshal(result.Value)
		if err != nil {
			return nil, fmt.Errorf("encode JoinRoom response: %w", err)
		}

		var room RoomJoinedResponse
		if err := json.Unmarshal(payload, &room); err != nil {
			return nil, fmt.Errorf("decode JoinRoom response: %w", err)
		}

		if room.RoomID == 0 {
			return nil, fmt.Errorf("JoinRoom returned an empty room ID")
		}

		return &room, nil

	case <-invokeCtx.Done():
		return nil, fmt.Errorf("JoinRoom invocation timed out: %w", invokeCtx.Err())
	}
}

func CloseRoom(
	ctx context.Context,
	client signalr.Client,
	roomID int64,
) error {
	if client == nil || client.State() != signalr.ClientConnected {
		return fmt.Errorf("referee hub is not connected")
	}

	if roomID <= 0 {
		return fmt.Errorf("invalid room ID")
	}

	invokeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	resultChannel := client.Invoke("CloseRoom", roomID)

	select {
	case result := <-resultChannel:
		if result.Error != nil {
			return fmt.Errorf("CloseRoom invocation failed: %w", result.Error)
		}

		return nil

	case <-invokeCtx.Done():
		return fmt.Errorf("CloseRoom invocation timed out: %w", invokeCtx.Err())
	}
}

func InvitePlayer(
	ctx context.Context,
	client signalr.Client,
	roomID int64,
	userID int,
) error {
	if client == nil || client.State() != signalr.ClientConnected {
		return fmt.Errorf("referee hub is not connected")
	}

	if roomID <= 0 {
		return fmt.Errorf("invalid room ID")
	}

	if userID <= 0 {
		return fmt.Errorf("invalid user ID")
	}

	invokeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	resultChannel := client.Invoke("InvitePlayer", roomID, userID)

	select {
	case result := <-resultChannel:
		if result.Error != nil {
			return fmt.Errorf("InvitePlayer invocation failed: %w", result.Error)
		}

		return nil

	case <-invokeCtx.Done():
		return fmt.Errorf("InvitePlayer invocation timed out: %w", invokeCtx.Err())
	}
}
