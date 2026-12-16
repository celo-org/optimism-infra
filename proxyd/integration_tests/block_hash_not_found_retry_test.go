package integration_tests

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ethereum-optimism/infra/proxyd"
	"github.com/stretchr/testify/require"
)

// TestBlockHashNotFoundRetry verifies that a read pinned to a block hash the backend doesn't
// know yet is retried when block_hash_not_found_retries is set, and only then: reads pinned
// by number, and groups without the option, return the first answer.
func TestBlockHashNotFoundRetry(t *testing.T) {
	const hash = "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"

	// The node answers "not found" to each call until failures runs out, like a backend
	// importing the block a moment after the client saw it elsewhere.
	var failures atomic.Int32
	answer := func(req proxyd.RPCReq) string {
		if failures.Add(-1) >= 0 {
			return `{"jsonrpc":"2.0","id":` + string(req.ID) + `,"error":{"code":-32001,"message":"block not found: hash ` + hash + `"}}`
		}
		return `{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":"0x1"}`
	}
	node := NewMockBackend(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		var batch []proxyd.RPCReq
		if json.Unmarshal(body, &batch) == nil {
			out := make([]string, len(batch))
			for i, req := range batch {
				out[i] = answer(req)
			}
			_, _ = w.Write([]byte("[" + strings.Join(out, ",") + "]"))
			return
		}
		var req proxyd.RPCReq
		require.NoError(t, json.Unmarshal(body, &req))
		_, _ = w.Write([]byte(answer(req)))
	}))
	defer node.Close()
	require.NoError(t, os.Setenv("NODE_URL", node.URL()))

	_, shutdown, err := proxyd.Start(ReadConfig("block_hash_not_found_retry"))
	require.NoError(t, err)
	defer shutdown()

	client := NewProxydClient("http://127.0.0.1:8545")
	call := map[string]interface{}{"to": "0x0000000000000000000000000000000000000000"}
	send := func(method string, params ...interface{}) string {
		node.Reset()
		res, code, err := client.SendRPC(method, params)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, code)
		return string(res)
	}

	t.Run("EIP-1898 hash is retried until the backend knows it", func(t *testing.T) {
		failures.Store(2)
		res := send("eth_call", call, map[string]interface{}{"blockHash": hash})
		require.Contains(t, res, `"result":"0x1"`)
		require.Len(t, node.Requests(), 3)
	})

	t.Run("bare hash is retried", func(t *testing.T) {
		failures.Store(1)
		res := send("eth_call", call, hash)
		require.Contains(t, res, `"result":"0x1"`)
		require.Len(t, node.Requests(), 2)
	})

	t.Run("eth_getLogs blockHash filter is retried", func(t *testing.T) {
		failures.Store(1)
		res := send("eth_getLogs", map[string]interface{}{"blockHash": hash})
		require.Contains(t, res, `"result":"0x1"`)
		require.Len(t, node.Requests(), 2)
	})

	t.Run("unknown hash fails after the retries", func(t *testing.T) {
		failures.Store(100)
		res := send("eth_call", call, map[string]interface{}{"blockHash": hash})
		require.Contains(t, res, "block not found: hash")
		require.Len(t, node.Requests(), 4)
	})

	t.Run("batch re-sends only the failed read", func(t *testing.T) {
		failures.Store(1) // the first entry fails, the second is answered
		node.Reset()
		res, code, err := client.SendBatchRPC(
			NewRPCReq("1", "eth_call", []interface{}{call, map[string]interface{}{"blockHash": hash}}),
			NewRPCReq("2", "eth_call", []interface{}{call, "0x10"}),
		)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, code)
		require.Equal(t, 2, strings.Count(string(res), `"result":"0x1"`))

		reqs := node.Requests()
		require.Len(t, reqs, 2)
		retried := string(reqs[1].Body)
		require.True(t, strings.HasPrefix(retried, "{"), "retry should be a single request, got %s", retried)
		require.Contains(t, retried, hash)
	})

	t.Run("read pinned by number is not retried", func(t *testing.T) {
		failures.Store(1)
		res := send("eth_call", call, "0x10")
		require.Contains(t, res, "block not found")
		require.Len(t, node.Requests(), 1)
	})

	t.Run("group without the option is not retried", func(t *testing.T) {
		failures.Store(1)
		res := send("eth_getBalance", "0x0000000000000000000000000000000000000000", map[string]interface{}{"blockHash": hash})
		require.Contains(t, res, "block not found: hash")
		require.Len(t, node.Requests(), 1)
	})
}
