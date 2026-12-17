package integration_tests

import (
	"os"
	"strings"
	"testing"

	"github.com/ethereum-optimism/infra/proxyd"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

func TestWSCompression(t *testing.T) {
	backendRes := `{"jsonrpc":"2.0","id":1,"result":"` + strings.Repeat("0x00", 512) + `"}`
	backend := NewMockWSBackend(nil, func(conn *websocket.Conn, msgType int, data []byte) {
		_ = conn.WriteMessage(websocket.TextMessage, []byte(backendRes))
	}, nil)
	defer backend.Close()
	require.NoError(t, os.Setenv("GOOD_BACKEND_RPC_URL", backend.URL()))

	for _, enabled := range []bool{true, false} {
		config := ReadConfig("ws")
		config.Server.EnableWSCompression = enabled
		_, shutdown, err := proxyd.Start(config)
		require.NoError(t, err)

		dialer := websocket.Dialer{EnableCompression: true}
		conn, res, err := dialer.Dial("ws://127.0.0.1:8546", nil) // nolint:bodyclose
		require.NoError(t, err)
		negotiated := strings.Contains(res.Header.Get("Sec-WebSocket-Extensions"), "permessage-deflate")
		require.Equal(t, enabled, negotiated)

		require.NoError(t, conn.WriteMessage(websocket.TextMessage, []byte(`{"id": 1, "method": "eth_subscribe", "params": ["newHeads"]}`)))
		_, msg, err := conn.ReadMessage()
		require.NoError(t, err)
		require.Equal(t, backendRes, string(msg))

		conn.Close()
		shutdown()
	}
}

func TestWSCompressionDecompressedSizeLimit(t *testing.T) {
	backend := NewMockWSBackend(nil, func(conn *websocket.Conn, msgType int, data []byte) {
		_ = conn.WriteMessage(websocket.TextMessage, []byte(`{"jsonrpc":"2.0","id":1,"result":"0x1"}`))
	}, nil)
	defer backend.Close()
	require.NoError(t, os.Setenv("GOOD_BACKEND_RPC_URL", backend.URL()))

	config := ReadConfig("ws")
	config.Server.EnableWSCompression = true
	_, shutdown, err := proxyd.Start(config)
	require.NoError(t, err)
	defer shutdown()

	dialer := websocket.Dialer{EnableCompression: true}
	conn, _, err := dialer.Dial("ws://127.0.0.1:8546", nil) // nolint:bodyclose
	require.NoError(t, err)
	defer conn.Close()

	// About 4 MiB decompressed (over the 256 KiB default limit), a few KiB on the wire.
	bomb := `{"id": 1, "method": "eth_subscribe", "params": ["` + strings.Repeat("a", 4<<20) + `"]}`
	// proxyd may hang up before the client finishes writing, so a write error is fine.
	_ = conn.WriteMessage(websocket.TextMessage, []byte(bomb))
	_, _, err = conn.ReadMessage()
	require.True(t, websocket.IsCloseError(err, websocket.CloseMessageTooBig), "got %v", err)
}
