package referee

import (
	"context"
	"errors"
	"strconv"
)

const chatRoomChannelKey = "sa:chat:rooms"

var ErrChatRoomNotFound = errors.New("chat room not found")

type chatRoomRedis interface {
	HSet(ctx context.Context, key, field string, value any) error
	HGet(ctx context.Context, key, field string, dst any) (bool, error)
	HDel(ctx context.Context, key, field string) error
}

type ChatRoomStore struct {
	redis chatRoomRedis
}

type ChatRoom struct {
	RoomID        int64 `json:"room_id"`
	ChatChannelID int   `json:"chat_channel_id"`
}

func NewChatRoomStore(redis chatRoomRedis) (*ChatRoomStore, error) {
	if redis == nil {
		return nil, errors.New("redis client is required")
	}

	return &ChatRoomStore{redis: redis}, nil
}

func (s *ChatRoomStore) Save(ctx context.Context, room ChatRoom) error {
	if room.RoomID <= 0 || room.ChatChannelID <= 0 {
		return errors.New("invalid room or chat channel ID")
	}

	return s.redis.HSet(
		ctx,
		chatRoomChannelKey,
		strconv.FormatInt(room.RoomID, 10),
		room,
	)
}

func (s *ChatRoomStore) Get(ctx context.Context, roomID int64) (ChatRoom, error) {
	if roomID <= 0 {
		return ChatRoom{}, errors.New("invalid room ID")
	}

	var room ChatRoom

	found, err := s.redis.HGet(
		ctx,
		chatRoomChannelKey,
		strconv.FormatInt(roomID, 10),
		&room,
	)
	if err != nil {
		return ChatRoom{}, err
	}

	if !found {
		return ChatRoom{}, ErrChatRoomNotFound
	}

	return room, nil
}

func (s *ChatRoomStore) Delete(ctx context.Context, roomID int64) error {
	if roomID <= 0 {
		return errors.New("invalid room ID")
	}

	return s.redis.HDel(
		ctx,
		chatRoomChannelKey,
		strconv.FormatInt(roomID, 10),
	)
}
