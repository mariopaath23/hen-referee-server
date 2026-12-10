package referee

import (
	"context"
	"fmt"
	"log"
	"net/http"

	"github.com/philippseith/signalr"
)

const HubURL = "https://spectator.ppy.sh/referee"

func Connect(
	ctx context.Context,
	tokens *TokenManager,
	broadcaster *Broadcaster,
) (signalr.Client, error) {
	if err := tokens.WaitForToken(ctx); err != nil {
		return nil, fmt.Errorf("wait for osu! authorization: %w", err)
	}

	headers := func() http.Header {
		h := make(http.Header)
		h.Set("Authorization", "Bearer "+tokens.AccessToken())
		return h
	}

	receiver := NewEventReceiver(broadcaster)

	client, err := signalr.NewClient(
		ctx,
		signalr.WithReceiver(receiver),
		signalr.WithHttpConnection(
			ctx,
			HubURL,
			signalr.WithHTTPHeaders(headers),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("create SignalR client: %w", err)
	}

	states := make(chan signalr.ClientState)
	stopObserving := client.ObserveStateChanged(states)

	client.Start()

	go func() {
		defer stopObserving()

		for state := range states {
			log.Printf("[referee-connection] state=%v error=%v", state, client.Err())
		}
	}()

	select {
	case err := <-client.WaitForState(ctx, signalr.ClientConnected):
		if err != nil {
			client.Stop()
			return nil, fmt.Errorf("connect to referee hub: %w", err)
		}
	case <-ctx.Done():
		client.Stop()
		return nil, fmt.Errorf("connect to referee hub: %w", ctx.Err())
	}

	log.Println("[referee-connection] connected to referee hub")

	return client, nil
}
