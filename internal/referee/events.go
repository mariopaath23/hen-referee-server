package referee

import (
	"encoding/json"
	"log"

	"github.com/philippseith/signalr"
)

type EventReceiver struct {
	signalr.Hub
	broadcaster *Broadcaster
}

func NewEventReceiver(broadcaster *Broadcaster) *EventReceiver {
	return &EventReceiver{
		broadcaster: broadcaster,
	}
}

func (r *EventReceiver) publish(name string, payload json.RawMessage) {
	log.Printf("[referee-event] %s payload=%s", name, string(payload))

	if r.broadcaster != nil {
		r.broadcaster.Publish(name, payload)
	}
}

func (r *EventReceiver) CountdownStarted(info json.RawMessage) {
	r.publish("CountdownStarted", info)
}

func (r *EventReceiver) CountdownStopped(info json.RawMessage) {
	r.publish("CountdownStopped", info)
}

func (r *EventReceiver) MatchAborted(info json.RawMessage) {
	r.publish("MatchAborted", info)
}

func (r *EventReceiver) MatchCompleted(info json.RawMessage) {
	r.publish("MatchCompleted", info)
}

func (r *EventReceiver) MatchStarted(info json.RawMessage) {
	r.publish("MatchStarted", info)
}

func (r *EventReceiver) MatchStateChanged(info json.RawMessage) {
	r.publish("MatchStateChanged", info)
}

func (r *EventReceiver) PlaylistItemAdded(info json.RawMessage) {
	r.publish("PlaylistItemAdded", info)
}

func (r *EventReceiver) PlaylistItemChanged(info json.RawMessage) {
	r.publish("PlaylistItemChanged", info)
}

func (r *EventReceiver) PlaylistItemRemoved(info json.RawMessage) {
	r.publish("PlaylistItemRemoved", info)
}

func (r *EventReceiver) Pong(message string) {
	log.Printf("[referee-event] Pong message=%q", message)
}

func (r *EventReceiver) RefereeAdded(info json.RawMessage) {
	r.publish("RefereeAdded", info)
}

func (r *EventReceiver) RefereeInvited(info json.RawMessage) {
	r.publish("RefereeInvited", info)
}

func (r *EventReceiver) RefereeRemoved(info json.RawMessage) {
	r.publish("RefereeRemoved", info)
}

func (r *EventReceiver) RollCompleted(info json.RawMessage) {
	r.publish("RollCompleted", info)
}

func (r *EventReceiver) RoomSettingsChanged(info json.RawMessage) {
	r.publish("RoomSettingsChanged", info)
}

func (r *EventReceiver) UserBanned(info json.RawMessage) {
	r.publish("UserBanned", info)
}

func (r *EventReceiver) UserJoined(info json.RawMessage) {
	r.publish("UserJoined", info)
}

func (r *EventReceiver) UserKicked(info json.RawMessage) {
	r.publish("UserKicked", info)
}

func (r *EventReceiver) UserLeft(info json.RawMessage) {
	r.publish("UserLeft", info)
}

func (r *EventReceiver) UserModsChanged(info json.RawMessage) {
	r.publish("UserModsChanged", info)
}

func (r *EventReceiver) UserStatusChanged(info json.RawMessage) {
	r.publish("UserStatusChanged", info)
}

func (r *EventReceiver) UserStyleChanged(info json.RawMessage) {
	r.publish("UserStyleChanged", info)
}

func (r *EventReceiver) UserTeamChanged(info json.RawMessage) {
	r.publish("UserTeamChanged", info)
}
