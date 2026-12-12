package referee

import (
	"context"
	"errors"
	"testing"
)

func TestChatRoomStoreSaveAndGet(t *testing.T) {
	redis := newFakeChatOAuthRedis()

	store, err := NewChatRoomStore(redis)
	if err != nil {
		t.Fatal(err)
	}

	expected := ChatRoom{
		RoomID:        12345,
		ChatChannelID: 67890,
	}

	if err := store.Save(context.Background(), expected); err != nil {
		t.Fatal(err)
	}

	actual, err := store.Get(context.Background(), expected.RoomID)
	if err != nil {
		t.Fatal(err)
	}

	if actual != expected {
		t.Fatalf("expected %+v, got %+v", expected, actual)
	}
}

func TestChatRoomStoreDelete(t *testing.T) {
	store, err := NewChatRoomStore(newFakeChatOAuthRedis())
	if err != nil {
		t.Fatal(err)
	}

	room := ChatRoom{RoomID: 12345, ChatChannelID: 67890}

	if err := store.Save(context.Background(), room); err != nil {
		t.Fatal(err)
	}

	if err := store.Delete(context.Background(), room.RoomID); err != nil {
		t.Fatal(err)
	}

	_, err = store.Get(context.Background(), room.RoomID)
	if !errors.Is(err, ErrChatRoomNotFound) {
		t.Fatalf("expected ErrChatRoomNotFound, got %v", err)
	}
}

func TestChatRoomStoreRejectsInvalidRoom(t *testing.T) {
	store, err := NewChatRoomStore(newFakeChatOAuthRedis())
	if err != nil {
		t.Fatal(err)
	}

	tests := []ChatRoom{
		{RoomID: 0, ChatChannelID: 123},
		{RoomID: -1, ChatChannelID: 123},
		{RoomID: 123, ChatChannelID: 0},
		{RoomID: 123, ChatChannelID: -1},
	}

	for _, room := range tests {
		if err := store.Save(context.Background(), room); err == nil {
			t.Errorf("expected invalid room to be rejected: %+v", room)
		}
	}
}

func TestChatRoomStoreGetMissingRoom(t *testing.T) {
	store, err := NewChatRoomStore(newFakeChatOAuthRedis())
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.Get(context.Background(), 12345)
	if !errors.Is(err, ErrChatRoomNotFound) {
		t.Fatalf("expected ErrChatRoomNotFound, got %v", err)
	}
}
