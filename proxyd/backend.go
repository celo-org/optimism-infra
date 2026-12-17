package proxyd

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/rand"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	sw "github.com/ethereum-optimism/infra/proxyd/pkg/avg-sliding-window"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/gorilla/websocket"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/xaionaro-go/weightedshuffle"
	"go.opentelemetry.io/contrib/instrumentation/net/http/httptrace/otelhttptrace"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"golang.org/x/sync/semaphore"
)

const (
	JSONRPCVersion         = "2.0"
	JSONRPCErrorInternal   = -32000
	notFoundRpcError       = -32601
	sanctionedAddressError = -32801
	blocksInStateFullNode  = 128
)

var (
	blockParamIndex = map[string]int{
		"eth_getBalance":          1,
		"eth_getCode":             1,
		"eth_getTransactionCount": 1,
		"eth_call":                1,
		"eth_getStorageAt":        2,
		"eth_getProof":            2,
		"eth_getBlockReceipts":    0,
	}
)

// blockHashHexLen is the length of a 0x-prefixed 32-byte block hash. Block numbers and
// tags are always shorter, so length distinguishes a hash selector from a number or tag.
const blockHashHexLen = 66

// debugMethodRequiresArchive reports whether a debug_* method must be served by an archive
// backend. Most of the namespace reads historical state (debug_trace*, debug_storageRangeAt)
// or receipts (debug_getRawReceipts), which full nodes prune, so it defaults to true.
// Returns false for non-debug methods; those are classified by block parameter instead.
func debugMethodRequiresArchive(req *RPCReq) bool {
	if !strings.HasPrefix(req.Method, "debug_") {
		return false
	}
	// Headers are never pruned, so debug_getRawHeader carries no historical-state or
	// receipt dependency. But it takes a BlockNumberOrHash, and geth-style backends
	// resolve non-hash selectors via BlockByNumberOrHash, which reads the block body --
	// data a snap-synced or partial-history full node may not have. Only hash selectors
	// skip that lookup and read the header directly, so only they are safe to exempt.
	if req.Method == "debug_getRawHeader" {
		return !selectsBlockByHash(req)
	}
	return true
}

// selectsBlockByHash reports whether the request's first parameter selects a block by hash,
// either as a bare hash string or as a {"blockHash": ...} object. Unparseable params fail
// safe to false, keeping the request archive-routed.
func selectsBlockByHash(req *RPCReq) bool {
	var params []interface{}
	if err := json.Unmarshal(req.Params, &params); err != nil || len(params) == 0 {
		return false
	}
	return isBlockHashSelector(params[0])
}

// isBlockHashSelector reports whether a block parameter selects a block by hash, either as
// a bare hash string or as a {"blockHash": ...} object.
func isBlockHashSelector(param interface{}) bool {
	switch p := param.(type) {
	case string:
		return len(p) == blockHashHexLen && strings.HasPrefix(p, "0x")
	case map[string]interface{}:
		_, ok := p["blockHash"]
		return ok
	}
	return false
}

// pinsBlockHash reports whether a block-addressed read (see blockParamIndex) or an
// eth_getLogs filter selects its block by hash.
func pinsBlockHash(req *RPCReq) bool {
	idx, ok := blockParamIndex[req.Method]
	if req.Method == "eth_getLogs" {
		idx, ok = 0, true
	}
	if !ok {
		return false
	}
	var params []interface{}
	if err := json.Unmarshal(req.Params, &params); err != nil || len(params) <= idx {
		return false
	}
	return isBlockHashSelector(params[idx])
}

// unknownBlockHashErrors returns the indexes of reads pinned to a block hash that failed
// because the backend doesn't know that hash. reth answers "block not found: hash 0x...";
// geth answers "header for hash not found", or "unknown block" for eth_getLogs.
func unknownBlockHashErrors(reqs []*RPCReq, res []*RPCRes) []int {
	if len(reqs) != len(res) {
		return nil
	}
	var idx []int
	for i, r := range res {
		if r == nil || r.Error == nil || !pinsBlockHash(reqs[i]) {
			continue
		}
		msg := r.Error.Message
		if strings.HasPrefix(msg, "block not found: hash") ||
			strings.Contains(msg, "header for hash not found") ||
			msg == "unknown block" {
			idx = append(idx, i)
		}
	}
	return idx
}

var (
	ErrParseErr = &RPCErr{
		Code:          -32700,
		Message:       "parse error",
		HTTPErrorCode: 400,
	}
	ErrInternal = &RPCErr{
		Code:          JSONRPCErrorInternal,
		Message:       "internal error",
		HTTPErrorCode: 500,
	}
	ErrMethodNotWhitelisted = &RPCErr{
		Code:          notFoundRpcError,
		Message:       "rpc method is not whitelisted",
		HTTPErrorCode: 403,
	}
	ErrEthSendTransactionUnsupported = &RPCErr{
		Code:          notFoundRpcError,
		Message:       "eth_sendTransaction is not supported; sign the transaction and submit it with eth_sendRawTransaction",
		HTTPErrorCode: 403,
	}
	ErrBackendOffline = &RPCErr{
		Code:          JSONRPCErrorInternal - 10,
		Message:       "backend offline",
		HTTPErrorCode: 503,
	}
	ErrNoBackends = &RPCErr{
		Code:          JSONRPCErrorInternal - 11,
		Message:       "no backend is currently healthy to serve traffic",
		HTTPErrorCode: 503,
	}
	ErrBackendOverCapacity = &RPCErr{
		Code:          JSONRPCErrorInternal - 12,
		Message:       "backend is over capacity",
		HTTPErrorCode: 429,
	}
	ErrBackendBadResponse = &RPCErr{
		Code:          JSONRPCErrorInternal - 13,
		Message:       "backend returned an invalid response",
		HTTPErrorCode: 500,
	}
	ErrTooManyBatchRequests = &RPCErr{
		Code:    JSONRPCErrorInternal - 14,
		Message: "too many RPC calls in batch request",
	}
	ErrGatewayTimeout = &RPCErr{
		Code:          JSONRPCErrorInternal - 15,
		Message:       "gateway timeout",
		HTTPErrorCode: 504,
	}
	ErrOverRateLimit = &RPCErr{
		Code:          JSONRPCErrorInternal - 16,
		Message:       "over rate limit",
		HTTPErrorCode: 429,
	}
	ErrOverSenderRateLimit = &RPCErr{
		Code:          JSONRPCErrorInternal - 17,
		Message:       "sender is over rate limit",
		HTTPErrorCode: 429,
	}
	ErrNotHealthy = &RPCErr{
		Code:          JSONRPCErrorInternal - 18,
		Message:       "backend is currently not healthy to serve traffic",
		HTTPErrorCode: 503,
	}
	ErrBlockOutOfRange = &RPCErr{
		Code:          JSONRPCErrorInternal - 19,
		Message:       "block is out of range",
		HTTPErrorCode: 400,
	}

	ErrRequestBodyTooLarge = &RPCErr{
		Code:          JSONRPCErrorInternal - 21,
		Message:       "request body too large",
		HTTPErrorCode: 413,
	}

	ErrBackendResponseTooLarge = &RPCErr{
		Code:          JSONRPCErrorInternal - 20,
		Message:       "backend response too large",
		HTTPErrorCode: 400,
	}

	ErrSanctionedAddress = &RPCErr{
		Code:          sanctionedAddressError,
		Message:       "address is sanctioned",
		HTTPErrorCode: 403,
	}
	ErrArchiveBackendUnavailable = &RPCErr{
		Code:          JSONRPCErrorInternal - 22,
		Message:       "no archive backend available to serve historical eth_getLogs range",
		HTTPErrorCode: 503,
	}

	ErrContextCanceled = &RPCErr{
		Code:          JSONRPCErrorInternal - 23,
		Message:       context.Canceled.Error(),
		HTTPErrorCode: 499,
	}

	ErrBackendUnexpectedJSONRPC = errors.New("backend returned an unexpected JSON-RPC response")

	ErrConsensusGetReceiptsCantBeBatched = errors.New("consensus_getReceipts cannot be batched")
	ErrConsensusGetReceiptsInvalidTarget = errors.New("unsupported consensus_receipts_target")
)

func ErrInvalidRequest(msg string) *RPCErr {
	return &RPCErr{
		Code:          -32600,
		Message:       msg,
		HTTPErrorCode: 400,
	}
}

func ErrInvalidParams(msg string) *RPCErr {
	return &RPCErr{
		Code:          -32602,
		Message:       msg,
		HTTPErrorCode: 400,
	}
}

// unsupportedMethodError returns the error to send for a method proxyd will not forward.
// eth_sendTransaction gets a dedicated, actionable message: it asks the node to hold the
// account key and sign the transaction, which a public endpoint does not do, so the fix
// is to sign client-side and use eth_sendRawTransaction. Every other non-whitelisted
// method gets the standard (operator-customizable) not-whitelisted error.
func unsupportedMethodError(method string) *RPCErr {
	if method == "eth_sendTransaction" {
		return ErrEthSendTransactionUnsupported
	}
	return ErrMethodNotWhitelisted
}

type Backend struct {
	Name                 string
	rpcURL               string
	receiptsTarget       string
	wsURL                string
	authUsername         string
	authPassword         string
	headers              map[string]string
	client               *LimitedHTTPClient
	dialer               *websocket.Dialer
	maxRetries           int
	maxResponseSize      int64
	maxRPS               int
	maxWSConns           int
	outOfServiceInterval time.Duration
	stripTrailingXFF     bool
	proxydIP             string

	skipPeerCountCheck bool
	forcedCandidate    bool
	archive            bool
	maxBlocksBack      uint64

	maxDegradedLatencyThreshold time.Duration
	maxLatencyThreshold         time.Duration
	maxErrorRateThreshold       float64

	latencySlidingWindow            *sw.AvgSlidingWindow
	networkRequestsSlidingWindow    *sw.AvgSlidingWindow
	intermittentErrorsSlidingWindow *sw.AvgSlidingWindow

	weight             int
	allowedStatusCodes []int
}

type BackendOpt func(b *Backend)

func WithBasicAuth(username, password string) BackendOpt {
	return func(b *Backend) {
		b.authUsername = username
		b.authPassword = password
	}
}

func WithAllowedStatusCodes(allowedStatusCodes []int) BackendOpt {
	return func(b *Backend) {
		b.allowedStatusCodes = allowedStatusCodes
	}
}

func WithHeaders(headers map[string]string) BackendOpt {
	return func(b *Backend) {
		b.headers = headers
	}
}

func WithTimeout(timeout time.Duration) BackendOpt {
	return func(b *Backend) {
		b.client.Timeout = timeout
	}
}

func WithMaxRetries(retries int) BackendOpt {
	return func(b *Backend) {
		b.maxRetries = retries
	}
}

func WithMaxResponseSize(size int64) BackendOpt {
	return func(b *Backend) {
		b.maxResponseSize = size
	}
}

func WithOutOfServiceDuration(interval time.Duration) BackendOpt {
	return func(b *Backend) {
		b.outOfServiceInterval = interval
	}
}

func WithMaxRPS(maxRPS int) BackendOpt {
	return func(b *Backend) {
		b.maxRPS = maxRPS
	}
}

func WithMaxWSConns(maxConns int) BackendOpt {
	return func(b *Backend) {
		b.maxWSConns = maxConns
	}
}

func WithTLSConfig(tlsConfig *tls.Config) BackendOpt {
	return func(b *Backend) {
		if b.client.Transport == nil {
			b.client.Transport = &http.Transport{}
		}
		b.client.Transport.(*http.Transport).TLSClientConfig = tlsConfig
	}
}

func WithStrippedTrailingXFF() BackendOpt {
	return func(b *Backend) {
		b.stripTrailingXFF = true
	}
}

func WithProxydIP(ip string) BackendOpt {
	return func(b *Backend) {
		b.proxydIP = ip
	}
}

func WithConsensusSkipPeerCountCheck(skipPeerCountCheck bool) BackendOpt {
	return func(b *Backend) {
		b.skipPeerCountCheck = skipPeerCountCheck
	}
}

func WithConsensusForcedCandidate(forcedCandidate bool) BackendOpt {
	return func(b *Backend) {
		b.forcedCandidate = forcedCandidate
	}
}

func WithArchive(archive bool) BackendOpt {
	return func(b *Backend) {
		b.archive = archive
	}
}

func WithBackendMaxBlocksBack(maxBlocksBack uint64) BackendOpt {
	return func(b *Backend) {
		b.maxBlocksBack = maxBlocksBack
	}
}

func WithWeight(weight int) BackendOpt {
	return func(b *Backend) {
		b.weight = weight
	}
}

func WithMaxDegradedLatencyThreshold(maxDegradedLatencyThreshold time.Duration) BackendOpt {
	return func(b *Backend) {
		b.maxDegradedLatencyThreshold = maxDegradedLatencyThreshold
	}
}

func WithMaxLatencyThreshold(maxLatencyThreshold time.Duration) BackendOpt {
	return func(b *Backend) {
		b.maxLatencyThreshold = maxLatencyThreshold
	}
}

func WithMaxErrorRateThreshold(maxErrorRateThreshold float64) BackendOpt {
	return func(b *Backend) {
		b.maxErrorRateThreshold = maxErrorRateThreshold
	}
}

func WithConsensusReceiptTarget(receiptsTarget string) BackendOpt {
	return func(b *Backend) {
		b.receiptsTarget = receiptsTarget
	}
}

func WithIntermittentNetworkErrorSlidingWindow(sw *sw.AvgSlidingWindow) BackendOpt {
	return func(b *Backend) {
		b.intermittentErrorsSlidingWindow = sw
	}
}

type indexedReqRes struct {
	index int
	req   *RPCReq
	res   *RPCRes
}

const proxydHealthzMethod = "proxyd_healthz"

const ConsensusGetReceiptsMethod = "consensus_getReceipts"

const ReceiptsTargetDebugGetRawReceipts = "debug_getRawReceipts"
const ReceiptsTargetAlchemyGetTransactionReceipts = "alchemy_getTransactionReceipts"
const ReceiptsTargetParityGetTransactionReceipts = "parity_getBlockReceipts"
const ReceiptsTargetEthGetTransactionReceipts = "eth_getBlockReceipts"

type ConsensusGetReceiptsResult struct {
	Method string      `json:"method"`
	Result interface{} `json:"result"`
}

// BlockHashOrNumberParameter is a non-conventional wrapper used by alchemy_getTransactionReceipts
type BlockHashOrNumberParameter struct {
	BlockHash   *common.Hash     `json:"blockHash"`
	BlockNumber *rpc.BlockNumber `json:"blockNumber"`
}

func NewBackend(
	name string,
	rpcURL string,
	wsURL string,
	rpcSemaphore *semaphore.Weighted,
	opts ...BackendOpt,
) *Backend {
	backend := &Backend{
		Name:            name,
		rpcURL:          rpcURL,
		wsURL:           wsURL,
		maxResponseSize: math.MaxInt64,
		client: &LimitedHTTPClient{
			Client: http.Client{
				Transport: otelhttp.NewTransport(http.DefaultTransport),
				Timeout:   5 * time.Second},
			sem:         rpcSemaphore,
			backendName: name,
		},
		dialer: &websocket.Dialer{},

		maxLatencyThreshold:         10 * time.Second,
		maxDegradedLatencyThreshold: 5 * time.Second,
		maxErrorRateThreshold:       0.5,

		latencySlidingWindow:            sw.NewSlidingWindow(),
		networkRequestsSlidingWindow:    sw.NewSlidingWindow(),
		intermittentErrorsSlidingWindow: sw.NewSlidingWindow(),

		allowedStatusCodes: []int{400, 413}, // Alchemy returns a 400 on bad JSONs, and Quicknode returns a 413 on too large requests
	}

	backend.Override(opts...)

	if !backend.stripTrailingXFF && backend.proxydIP == "" {
		log.Warn("proxied requests' XFF header will not contain the proxyd ip address")
	}

	return backend
}

func (b *Backend) Override(opts ...BackendOpt) {
	for _, opt := range opts {
		opt(b)
	}
}

func (b *Backend) Forward(ctx context.Context, reqs []*RPCReq, isBatch bool) ([]*RPCRes, error) {
	_, span := tracer.Start(ctx, "ForwardFunction")
	defer span.End()

	var lastError error
	// <= to account for the first attempt not technically being
	// a retry
	for i := 0; i <= b.maxRetries; i++ {
		RecordBatchRPCForward(ctx, b.Name, reqs, RPCRequestSourceHTTP)
		metricLabelMethod := reqs[0].Method
		if isBatch {
			metricLabelMethod = "<batch>"
		}
		timer := prometheus.NewTimer(
			rpcBackendRequestDurationSumm.WithLabelValues(
				b.Name,
				metricLabelMethod,
				strconv.FormatBool(isBatch),
			),
		)

		log.Trace(
			"forwarding request to backend",
			"name", b.Name,
			"req_id", GetReqID(ctx),
			"attempt_count", i+1,
			"max_attempts", b.maxRetries+1,
			"method", metricLabelMethod,
		)
		res, err := b.doForward(ctx, reqs, isBatch)
		switch err {
		case nil: // do nothing
		case ErrContextCanceled:
			// return immediately on client cancellation
			log.Debug("context canceled while forwarding request",
				"name", b.Name,
				"req_id", GetReqID(ctx),
			)
			return nil, err
		case ErrBackendResponseTooLarge:
			log.Warn(
				"backend response too large",
				"name", b.Name,
				"req_id", GetReqID(ctx),
				"max", b.maxResponseSize,
				"method", metricLabelMethod,
			)
			RecordBatchRPCError(ctx, b.Name, reqs, err)
		case ErrBackendOverCapacity:
			log.Warn(
				"backend over capacity",
				"name", b.Name,
				"req_id", GetReqID(ctx),
				"method", metricLabelMethod,
			)
			RecordBatchRPCError(ctx, b.Name, reqs, err)
		case ErrConsensusGetReceiptsCantBeBatched:
			log.Warn(
				"Received unsupported batch request for consensus_getReceipts",
				"name", b.Name,
				"req_id", GetReqID(ctx),
				"err", err,
			)
		case ErrConsensusGetReceiptsInvalidTarget:
			log.Error(
				"Unsupported consensus_receipts_target for consensus_getReceipts",
				"name", b.Name,
				"req_id", GetReqID(ctx),
				"err", err,
			)
		// ErrBackendUnexpectedJSONRPC occurs because infura responds with a single JSON-RPC object
		// to a batch request whenever any Request Object in the batch would induce a partial error.
		// We don't label the backend offline in this case. But the error is still returned to
		// callers so failover can occur if needed.
		case ErrBackendUnexpectedJSONRPC:
			log.Debug(
				"Received unexpected JSON-RPC response",
				"name", b.Name,
				"req_id", GetReqID(ctx),
				"err", err,
			)
		default:
			lastError = err
			log.Warn(
				"backend request failed, trying again",
				"name", b.Name,
				"req_id", GetReqID(ctx),
				"err", err,
				"method", metricLabelMethod,
				"attempt_count", i+1,
				"max_retries", b.maxRetries+1,
			)
			timer.ObserveDuration()
			RecordBatchRPCError(ctx, b.Name, reqs, err)
			sleepContext(ctx, calcBackoff(i))
			continue
		}
		timer.ObserveDuration()

		MaybeRecordErrorsInRPCRes(ctx, b.Name, reqs, res)
		return res, err
	}

	return nil, wrapErr(lastError, "permanent error forwarding request")
}

func (b *Backend) ProxyWS(clientConn *websocket.Conn, methodWhitelist *StringSet, server *Server) (*WSProxier, error) {
	backendConn, _, err := b.dialer.Dial(b.wsURL, nil) // nolint:bodyclose
	if err != nil {
		return nil, wrapErr(err, "error dialing backend")
	}

	activeBackendWsConnsGauge.WithLabelValues(b.Name).Inc()
	return NewWSProxier(b, clientConn, backendConn, methodWhitelist, server), nil
}

// ForwardRPC makes a call directly to a backend and populate the response into `res`
func (b *Backend) ForwardRPC(ctx context.Context, res *RPCRes, id string, method string, params ...any) error {
	_, span := tracer.Start(ctx, "ForwardRPCFunction")
	defer span.End()

	jsonParams, err := json.Marshal(params)
	if err != nil {
		return err
	}

	rpcReq := RPCReq{
		JSONRPC: JSONRPCVersion,
		Method:  method,
		Params:  jsonParams,
		ID:      []byte(id),
	}

	slicedRes, err := b.doForward(ctx, []*RPCReq{&rpcReq}, false)
	if err != nil {
		return err
	}

	if len(slicedRes) != 1 {
		return fmt.Errorf("unexpected response len for non-batched request (len != 1)")
	}
	if slicedRes[0].IsError() {
		return fmt.Errorf("backend error: %s", slicedRes[0].Error.Error())
	}

	*res = *(slicedRes[0])
	return nil
}

func (b *Backend) doForward(ctx context.Context, rpcReqs []*RPCReq, isBatch bool) ([]*RPCRes, error) {
	ctx, span := tracer.Start(ctx, "doForwardFunction")
	defer span.End()

	// we are concerned about network error rates, so we record 1 request independently of how many are in the batch
	b.networkRequestsSlidingWindow.Incr()

	translatedReqs := make(map[string]*RPCReq, len(rpcReqs))
	// translate consensus_getReceipts to receipts target
	// right now we only support non-batched
	if isBatch {
		for _, rpcReq := range rpcReqs {
			if rpcReq.Method == ConsensusGetReceiptsMethod {
				return nil, ErrConsensusGetReceiptsCantBeBatched
			}
		}
	} else {
		for _, rpcReq := range rpcReqs {
			if rpcReq.Method == ConsensusGetReceiptsMethod {
				translatedReqs[string(rpcReq.ID)] = rpcReq
				rpcReq.Method = b.receiptsTarget
				var reqParams []rpc.BlockNumberOrHash
				err := json.Unmarshal(rpcReq.Params, &reqParams)
				if err != nil {
					return nil, ErrInvalidRequest("invalid request")
				}

				var translatedParams []byte
				switch rpcReq.Method {
				case ReceiptsTargetDebugGetRawReceipts,
					ReceiptsTargetEthGetTransactionReceipts,
					ReceiptsTargetParityGetTransactionReceipts:
					// conventional methods use an array of strings having either block number or block hash
					// i.e. ["0xc6ef2fc5426d6ad6fd9e2a26abeab0aa2411b7ab17f30a99d3cb96aed1d1055b"]
					params := make([]string, 1)
					if reqParams[0].BlockNumber != nil {
						params[0] = reqParams[0].BlockNumber.String()
					} else {
						params[0] = reqParams[0].BlockHash.Hex()
					}
					translatedParams = mustMarshalJSON(params)
				case ReceiptsTargetAlchemyGetTransactionReceipts:
					// alchemy uses an array of object with either block number or block hash
					// i.e. [{ blockHash: "0xc6ef2fc5426d6ad6fd9e2a26abeab0aa2411b7ab17f30a99d3cb96aed1d1055b" }]
					params := make([]BlockHashOrNumberParameter, 1)
					if reqParams[0].BlockNumber != nil {
						params[0].BlockNumber = reqParams[0].BlockNumber
					} else {
						params[0].BlockHash = reqParams[0].BlockHash
					}
					translatedParams = mustMarshalJSON(params)
				default:
					return nil, ErrConsensusGetReceiptsInvalidTarget
				}

				rpcReq.Params = translatedParams
			}
		}
	}

	isSingleElementBatch := len(rpcReqs) == 1

	// Single element batches are unwrapped before being sent
	// since Alchemy handles single requests better than batches.
	var body []byte
	if isSingleElementBatch {
		body = mustMarshalJSON(rpcReqs[0])
	} else {
		body = mustMarshalJSON(rpcReqs)
	}

	// Inject DNS/TLS hooks
	clientTrace := otelhttptrace.NewClientTrace(ctx)
	ctx = httptrace.WithClientTrace(ctx, clientTrace)

	httpReq, err := http.NewRequestWithContext(ctx, "POST", b.rpcURL, bytes.NewReader(body))
	if err != nil {
		b.intermittentErrorsSlidingWindow.Incr()
		RecordBackendNetworkErrorRateSlidingWindow(b, b.ErrorRate())
		return nil, wrapErr(err, "error creating backend request")
	}

	if b.authPassword != "" {
		httpReq.SetBasicAuth(b.authUsername, b.authPassword)
	}

	xForwardedFor := GetXForwardedFor(ctx)
	if b.stripTrailingXFF {
		xForwardedFor = stripXFF(xForwardedFor)
	} else if b.proxydIP != "" {
		xForwardedFor = fmt.Sprintf("%s, %s", xForwardedFor, b.proxydIP)
	}

	httpReq.Header.Set("content-type", "application/json")
	httpReq.Header.Set("X-Forwarded-For", xForwardedFor)

	for name, value := range b.headers {
		httpReq.Header.Set(name, value)
	}

	start := time.Now()
	httpRes, err := b.client.DoLimited(httpReq)
	if err != nil {
		// The client went away, either while queued on the semaphore or mid-request.
		// That says nothing about the backend's health, and there is nobody left to
		// answer, so don't count it and don't fail over.
		if errors.Is(err, ErrContextCanceled) || errors.Is(err, context.Canceled) {
			return nil, ErrContextCanceled
		}
		// Check if this is a "too many requests" error from our own rate limiter
		// to enable failover to other backends instead of retrying the same one.
		// Local semaphore saturation is not a backend error either.
		if strings.Contains(err.Error(), "too many requests") {
			return nil, ErrBackendOverCapacity
		}
		b.intermittentErrorsSlidingWindow.Incr()
		RecordBackendNetworkErrorRateSlidingWindow(b, b.ErrorRate())
		return nil, wrapErr(err, "error in backend request")
	}
	defer httpRes.Body.Close()

	metricLabelMethod := rpcReqs[0].Method
	if isBatch {
		metricLabelMethod = "<batch>"
	}
	rpcBackendHTTPResponseCodesTotal.WithLabelValues(
		GetAuthCtx(ctx),
		b.Name,
		metricLabelMethod,
		strconv.Itoa(httpRes.StatusCode),
		strconv.FormatBool(isBatch),
	).Inc()

	// if the response in unsuccessful and its status code is unexpected, consider that as an unhealthy backend
	if httpRes.StatusCode != 200 && !slices.Contains(b.allowedStatusCodes, httpRes.StatusCode) {
		b.intermittentErrorsSlidingWindow.Incr()
		RecordBackendNetworkErrorRateSlidingWindow(b, b.ErrorRate())
		// Return ErrBackendOverCapacity for 429 responses to enable failover to other backends
		if httpRes.StatusCode == 429 {
			return nil, ErrBackendOverCapacity
		}
		return nil, fmt.Errorf("response code %d", httpRes.StatusCode)
	}

	resB, err := io.ReadAll(LimitReader(httpRes.Body, b.maxResponseSize))
	if errors.Is(err, ErrLimitReaderOverLimit) {
		return nil, ErrBackendResponseTooLarge
	}
	if err != nil {
		b.intermittentErrorsSlidingWindow.Incr()
		RecordBackendNetworkErrorRateSlidingWindow(b, b.ErrorRate())
		return nil, wrapErr(err, "error reading response body")
	}

	var rpcRes []*RPCRes
	if isSingleElementBatch {
		var singleRes RPCRes
		if err := json.Unmarshal(resB, &singleRes); err != nil {
			return nil, ErrBackendBadResponse
		}
		rpcRes = []*RPCRes{
			&singleRes,
		}
	} else {
		if err := json.Unmarshal(resB, &rpcRes); err != nil {
			// Infura may return a single JSON-RPC response if, for example, the batch contains a request for an unsupported method
			if responseIsNotBatched(resB) {
				b.intermittentErrorsSlidingWindow.Incr()
				RecordBackendNetworkErrorRateSlidingWindow(b, b.ErrorRate())
				return nil, ErrBackendUnexpectedJSONRPC
			}
			b.intermittentErrorsSlidingWindow.Incr()
			RecordBackendNetworkErrorRateSlidingWindow(b, b.ErrorRate())
			return nil, ErrBackendBadResponse
		}
	}

	if len(rpcReqs) != len(rpcRes) {
		b.intermittentErrorsSlidingWindow.Incr()
		RecordBackendNetworkErrorRateSlidingWindow(b, b.ErrorRate())
		return nil, ErrBackendUnexpectedJSONRPC
	}

	// capture the HTTP status code in the response. this will only
	// ever be 400 given the status check on line 318 above.
	if httpRes.StatusCode != 200 {
		for _, res := range rpcRes {
			res.Error.HTTPErrorCode = httpRes.StatusCode
		}
	}
	duration := time.Since(start)
	b.latencySlidingWindow.Add(float64(duration))
	RecordBackendNetworkLatencyAverageSlidingWindow(b, time.Duration(b.latencySlidingWindow.Avg()))
	RecordBackendNetworkErrorRateSlidingWindow(b, b.ErrorRate())

	// enrich the response with the actual request method
	for _, res := range rpcRes {
		translatedReq, exist := translatedReqs[string(res.ID)]
		if exist {
			res.Result = ConsensusGetReceiptsResult{
				Method: translatedReq.Method,
				Result: res.Result,
			}
		}
	}

	sortBatchRPCResponse(rpcReqs, rpcRes)

	return rpcRes, nil
}

// IsHealthy checks if the backend is able to serve traffic, based on dynamic parameters
func (b *Backend) IsHealthy() bool {
	errorRate := b.ErrorRate()
	avgLatency := time.Duration(b.latencySlidingWindow.Avg())
	if errorRate >= b.maxErrorRateThreshold {
		return false
	}
	if avgLatency >= b.maxLatencyThreshold {
		return false
	}
	return true
}

// ErrorRate returns the instant error rate of the backend
func (b *Backend) ErrorRate() (errorRate float64) {
	// we only really start counting the error rate after a minimum of 10 requests
	// this is to avoid false positives when the backend is just starting up
	if b.networkRequestsSlidingWindow.Sum() >= 10 {
		errorRate = b.intermittentErrorsSlidingWindow.Sum() / b.networkRequestsSlidingWindow.Sum()
	}
	return errorRate
}

// IsDegraded checks if the backend is serving traffic in a degraded state (i.e. used as a last resource)
func (b *Backend) IsDegraded() bool {
	avgLatency := time.Duration(b.latencySlidingWindow.Avg())
	return avgLatency >= b.maxDegradedLatencyThreshold
}

func responseIsNotBatched(b []byte) bool {
	var r RPCRes
	return json.Unmarshal(b, &r) == nil
}

// sortBatchRPCResponse sorts the RPCRes slice according to the position of its corresponding ID in the RPCReq slice
func sortBatchRPCResponse(req []*RPCReq, res []*RPCRes) {
	pos := make(map[string]int, len(req))
	for i, r := range req {
		key := string(r.ID)
		if _, ok := pos[key]; ok {
			panic("bug! detected requests with duplicate IDs")
		}
		pos[key] = i
	}

	sort.Slice(res, func(i, j int) bool {
		l := res[i].ID
		r := res[j].ID
		return pos[string(l)] < pos[string(r)]
	})
}

type BackendGroup struct {
	Name                        string
	Backends                    []*Backend
	WeightedRouting             bool
	SkipEIP1898                 bool
	Consensus                   *ConsensusPoller
	FallbackBackends            map[string]bool
	routingStrategy             RoutingStrategy
	multicallSendRawTransaction bool
	multicallRPCErrorCheck      bool
	RestrictArchiveNodeTraffic  bool
	ArchiveBlockThreshold       uint64
	BlockHashPreferNonArchive   bool
	BlockHashNotFoundRetries    int
	BlockHashNotFoundRetryDelay time.Duration
}

func (bg *BackendGroup) GetRoutingStrategy() RoutingStrategy {
	return bg.routingStrategy
}

func (bg *BackendGroup) MulticallSendRawTransaction() bool {
	return bg.multicallSendRawTransaction
}

// hasArchiveBackend reports whether the group is configured with at least one archive
// backend (regardless of current health). Used to tell a transient archive outage apart
// from a deployment that simply runs no archive backends.
func (bg *BackendGroup) hasArchiveBackend() bool {
	for _, b := range bg.Backends {
		if b.archive {
			return true
		}
	}
	return false
}

func (bg *BackendGroup) Fallbacks() []*Backend {
	fallbacks := []*Backend{}
	for _, a := range bg.Backends {
		if fallback, ok := bg.FallbackBackends[a.Name]; ok && fallback {
			fallbacks = append(fallbacks, a)
		}
	}
	return fallbacks
}

func (bg *BackendGroup) Primaries() []*Backend {
	primaries := []*Backend{}
	for _, a := range bg.Backends {
		fallback, ok := bg.FallbackBackends[a.Name]
		if ok && !fallback {
			primaries = append(primaries, a)
		}
	}
	return primaries
}

// NOTE: BackendGroup Forward contains the log for balancing with consensus aware
func (bg *BackendGroup) Forward(ctx context.Context, rpcReqs []*RPCReq, isBatch bool) ([]*RPCRes, string, error) {
	if len(rpcReqs) == 0 {
		return nil, "", nil
	}

	backends := bg.orderedBackendsForRequest()

	overriddenResponses := make([]*indexedReqRes, 0)
	rewrittenReqs := make([]*RPCReq, 0, len(rpcReqs))

	// When routing_strategy is set to `consensus_aware` the backend group acts as a load balancer
	// serving traffic from any backend that agrees in the consensus group
	// We also rewrite block tags to enforce compliance with consensus
	if bg.Consensus != nil {
		rpcReqs, overriddenResponses = bg.OverwriteConsensusResponses(rpcReqs, overriddenResponses, rewrittenReqs)
	}

	// When routing_strategy is set to 'multicall' the request will be forward to all backends
	// and return the first successful response
	if (bg.GetRoutingStrategy() == MulticallRoutingStrategy || bg.multicallSendRawTransaction) && isValidMulticallTx(rpcReqs) && !isBatch {
		// Count here too: this branch returns before the shared rpcRequestsTotal.Inc() below.
		rpcRequestsTotal.Inc()
		backendResp := bg.ExecuteMulticall(ctx, rpcReqs)
		return backendResp.RPCRes, backendResp.ServedBy, backendResp.error
	}

	// Determine if archive is required
	archiveRequired := false
	getLogsArchiveRequired := false
	for _, req := range rpcReqs {
		// debug_* methods require archive nodes, except those reading never-pruned data.
		if debugMethodRequiresArchive(req) {
			archiveRequired = true
			break
		}

		// eth_getLogs carries its block bounds in a filter object (fromBlock/toBlock),
		// not a positional param, so it can't use blockParamIndex. Route to archive when
		// its oldest bound is beyond the archive threshold, or when it pins a blockHash.
		if req.Method == "eth_getLogs" {
			if bg.Consensus != nil && getLogsRequiresArchive(req, bg.Consensus.GetLatestBlockNumber(), bg.ArchiveBlockThreshold) {
				archiveRequired = true
				getLogsArchiveRequired = true
			}
			continue
		}

		idx, ok := blockParamIndex[req.Method]
		if !ok {
			continue
		}
		var params []interface{}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			log.Error("error unmarshalling params for archive-aware methods",
				"req_id", GetReqID(ctx),
				"error", err)
			return nil, "", ErrInvalidRequest("invalid request")
		}
		if len(params) <= idx {
			continue // no block param, skip
		}

		blockParam := extractBlockParameter(params[idx])
		if blockParam == "" {
			// Special case: if it's a map with blockHash, assume archive is required
			// (unless block_hash_prefer_non_archive relies on the archive-error retry).
			if blockParamMap, ok := params[idx].(map[string]interface{}); ok && !bg.BlockHashPreferNonArchive {
				if _, exists := blockParamMap["blockHash"]; exists {
					archiveRequired = true
				}
			}
			continue
		}

		if bg.Consensus != nil && requiresArchiveForBlock(blockParam, bg.Consensus.GetLatestBlockNumber(), bg.ArchiveBlockThreshold) {
			archiveRequired = true
		}
	}

	// Filter backends based on archive requirement
	if archiveRequired {
		var archiveBackends []*Backend
		for _, backend := range backends {
			if backend.archive {
				archiveBackends = append(archiveBackends, backend)
			}
		}
		if len(archiveBackends) > 0 {
			backends = archiveBackends
		} else if getLogsArchiveRequired && bg.hasArchiveBackend() {
			// The group runs archive backends but none are currently healthy. Serving an
			// old eth_getLogs range from a full node would return a silent empty result for
			// pruned blocks, so fail loudly instead of best-effort routing to a full node.
			return nil, "", ErrArchiveBackendUnavailable
		}
		rpcArchiveRequestsTotal.Inc()
	} else if bg.RestrictArchiveNodeTraffic {
		// When restrict_archive_node_traffic is enabled and request doesn't require archive,
		// prefer non-archive backends but fall back to archive backends if none available
		var nonArchiveBackends []*Backend
		for _, backend := range backends {
			if !backend.archive {
				nonArchiveBackends = append(nonArchiveBackends, backend)
			}
		}
		if len(nonArchiveBackends) > 0 {
			backends = nonArchiveBackends
		}
		// If no non-archive backends available, use archive backends as fallback (keep original backends list)
	}

	if bg.Consensus != nil {
		backends = filterByMaxBlocksBack(rpcReqs, backends, uint64(bg.Consensus.GetLatestBlockNumber()))
	}

	rpcRequestsTotal.Inc()

	ch := make(chan BackendGroupRPCResponse)
	go func() {
		defer close(ch)
		backendResp := bg.ForwardRequestToBackendGroup(rpcReqs, backends, ctx, isBatch)
		if errors.Is(backendResp.error, ErrNoBackends) {
			RecordUnserviceableRequest(ctx, RPCRequestSourceHTTP)
		}
		ch <- *backendResp
	}()
	backendResp := <-ch

	if backendResp.error != nil {
		log.Error("error serving requests",
			"req_id", GetReqID(ctx),
			"auth", GetAuthCtx(ctx),
			"err", backendResp.error,
		)
		return backendResp.RPCRes, backendResp.ServedBy, backendResp.error
	}

	backendResp = bg.retryUnknownBlockHash(ctx, rpcReqs, backends, backendResp)

	// re-apply overridden responses
	log.Trace("successfully served request overriding responses",
		"req_id", GetReqID(ctx),
		"auth", GetAuthCtx(ctx),
	)
	res := OverrideResponses(backendResp.RPCRes, overriddenResponses)
	return res, backendResp.ServedBy, backendResp.error
}

// retryUnknownBlockHash re-sends the reads pinned to a block hash that the backend didn't
// know yet (block_hash_not_found_retries), waiting BlockHashNotFoundRetryDelay before each
// attempt, and merges their new answers into the response. Only those reads are re-sent:
// the other entries of a batch were already answered and may not be idempotent. A hash
// that never existed still fails, after the full wait.
func (bg *BackendGroup) retryUnknownBlockHash(
	ctx context.Context,
	rpcReqs []*RPCReq,
	backends []*Backend,
	resp BackendGroupRPCResponse,
) BackendGroupRPCResponse {
	if bg.BlockHashNotFoundRetries <= 0 {
		return resp
	}
	failed := unknownBlockHashErrors(rpcReqs, resp.RPCRes)
	if len(failed) == 0 {
		return resp
	}

	res := append([]*RPCRes(nil), resp.RPCRes...)
	for attempt := 0; attempt < bg.BlockHashNotFoundRetries && len(failed) > 0 && ctx.Err() == nil; attempt++ {
		select {
		case <-ctx.Done():
			continue
		case <-time.After(bg.BlockHashNotFoundRetryDelay):
		}
		sub := make([]*RPCReq, len(failed))
		for j, k := range failed {
			sub[j] = rpcReqs[k]
		}
		retry := bg.ForwardRequestToBackendGroup(sub, backends, ctx, len(sub) > 1)
		if retry.error != nil || len(retry.RPCRes) != len(sub) {
			continue
		}
		for j, k := range failed {
			res[k] = retry.RPCRes[j]
		}
		var still []int
		for _, j := range unknownBlockHashErrors(sub, retry.RPCRes) {
			still = append(still, failed[j])
		}
		failed = still
	}

	if len(failed) > 0 {
		log.Debug("block hash still unknown after retries",
			"req_id", GetReqID(ctx),
			"auth", GetAuthCtx(ctx),
			"retries", bg.BlockHashNotFoundRetries,
		)
	}
	RecordBlockHashNotFoundRetry(ctx, bg.Name, len(failed) == 0)
	resp.RPCRes = res
	return resp
}

func isValidMulticallTx(rpcReqs []*RPCReq) bool {
	if len(rpcReqs) == 1 {
		if rpcReqs[0].Method == "eth_sendRawTransaction" {
			return true
		}
	}
	return false
}

// Using special struct since servedBy may not be populated if error occurs
type multicallTuple struct {
	response    *BackendGroupRPCResponse
	backendName string
}

func (bg *BackendGroup) ExecuteMulticall(ctx context.Context, rpcReqs []*RPCReq) *BackendGroupRPCResponse {

	// Create ctx without cancel so background tasks process
	// after original request returns
	bgCtx := context.WithoutCancel(ctx)

	log.Info("executing multicall routing strategy",
		"req_id", GetReqID(bgCtx),
		"auth", GetAuthCtx(bgCtx),
	)
	var wg sync.WaitGroup
	ch := make(chan *multicallTuple, len(bg.Backends))
	for _, backend := range bg.Backends {
		wg.Add(1)
		go bg.MulticallRequest(backend, rpcReqs, &wg, bgCtx, ch)
	}

	go func() {
		wg.Wait()
		log.Debug("closing multicall channel",
			"req_id", GetReqID(bgCtx),
			"auth", GetAuthCtx(bgCtx),
		)
		close(ch)
	}()

	// Wait for a response under the original request deadline (ctx); the fan-out
	// goroutines keep delivering on the detached bgCtx after this returns.
	resp, unserviceable := bg.ProcessMulticallResponses(ch, ctx)
	if unserviceable {
		RecordUnserviceableRequest(bgCtx, RPCRequestSourceHTTP)
	}
	return resp
}

func (bg *BackendGroup) MulticallRequest(backend *Backend, rpcReqs []*RPCReq, wg *sync.WaitGroup, ctx context.Context, ch chan *multicallTuple) {
	defer wg.Done()
	log.Debug("forwarding multicall request to backend",
		"req_id", GetReqID(ctx),
		"auth", GetAuthCtx(ctx),
		"backend", backend.Name,
	)

	RecordBackendGroupMulticallRequest(bg, backend.Name)
	backendResp := bg.ForwardRequestToBackendGroup(rpcReqs, []*Backend{backend}, ctx, false)

	multicallResp := &multicallTuple{
		response:    backendResp,
		backendName: backend.Name,
	}

	log.Debug("placing multicall response into channel",
		"req_id", GetReqID(ctx),
		"auth", GetAuthCtx(ctx),
		"backend", backend.Name,
	)

	ch <- multicallResp

	log.Trace("placed multicall response into channel",
		"req_id", GetReqID(ctx),
		"auth", GetAuthCtx(ctx),
		"backend", backend.Name,
	)

	if backendResp.error != nil {
		log.Error("received multicall error response from backend",
			"req_id", GetReqID(ctx),
			"auth", GetAuthCtx(ctx),
			"backend", backend.Name,
			"error", backendResp.error.Error(),
		)
		RecordBackendGroupMulticallCompletion(bg, backend.Name, backendResp.error.Error())
	} else {
		RecordBackendGroupMulticallCompletion(bg, backend.Name, "nil")
	}
}

// ProcessMulticallResponses returns the first successful response, or the last failed one.
// The bool (unserviceable) is true only if no backend served the request at all; a JSON-RPC error
// from a backend still counts as served.
func (bg *BackendGroup) ProcessMulticallResponses(ch chan *multicallTuple, ctx context.Context) (*BackendGroupRPCResponse, bool) {
	var finalResp *BackendGroupRPCResponse
	allBackendsUnserviceable := true
	i := 0
	for {
		var multicallResp *multicallTuple
		var ok bool
		select {
		case <-ctx.Done():
			log.Warn("multicall timed out waiting for a response",
				"req_id", GetReqID(ctx),
				"auth", GetAuthCtx(ctx),
				"response_count", i,
			)
			return &BackendGroupRPCResponse{
				RPCRes:   nil,
				ServedBy: "",
				error:    ErrGatewayTimeout,
			}, allBackendsUnserviceable
		case multicallResp, ok = <-ch:
		}
		if !ok {
			log.Trace("multicall response channel closed",
				"req_id", GetReqID(ctx),
				"auth", GetAuthCtx(ctx),
				"response_count", i,
			)
			if i > 0 {
				return finalResp, allBackendsUnserviceable
			}
			return &BackendGroupRPCResponse{
				RPCRes:   nil,
				ServedBy: "",
				error:    errors.New("no multicall response received"),
			}, true
		}

		i++
		resp := multicallResp.response
		backendName := multicallResp.backendName

		if resp.error != nil {
			log.Error("received error response from multicall channel",
				"req_id", GetReqID(ctx),
				"auth", GetAuthCtx(ctx),
				"err", resp.error,
				"backend", backendName,
			)
			if !errors.Is(resp.error, ErrNoBackends) {
				allBackendsUnserviceable = false
			}
			finalResp = resp
			continue
		}
		allBackendsUnserviceable = false

		// multicall only carries a single eth_sendRawTransaction, never a batch
		if bg.multicallRPCErrorCheck && len(resp.RPCRes) > 0 && resp.RPCRes[0].IsError() {
			log.Warn("received RPC error response from multicall channel, waiting for another backend",
				"req_id", GetReqID(ctx),
				"auth", GetAuthCtx(ctx),
				"rpc_err", resp.RPCRes[0].Error,
				"backend", backendName,
			)
			finalResp = resp
			continue
		}
		log.Info("received successful response from multicall channel",
			"req_id", GetReqID(ctx),
			"auth", GetAuthCtx(ctx),
			"served_by", resp.ServedBy,
			"backend", backendName,
		)
		return resp, false
	}
}

func (bg *BackendGroup) ProxyWS(ctx context.Context, clientConn *websocket.Conn, methodWhitelist *StringSet, server *Server) (*WSProxier, error) {
	for _, back := range bg.Backends {
		if back.archive {
			log.Debug(
				"skipping archive backend for WS proxy",
				"name", back.Name,
				"req_id", GetReqID(ctx),
				"auth", GetAuthCtx(ctx),
			)
			continue
		}
		proxier, err := back.ProxyWS(clientConn, methodWhitelist, server)
		if errors.Is(err, ErrBackendOffline) {
			log.Warn(
				"skipping offline backend",
				"name", back.Name,
				"req_id", GetReqID(ctx),
				"auth", GetAuthCtx(ctx),
			)
			continue
		}
		if errors.Is(err, ErrBackendOverCapacity) {
			log.Warn(
				"skipping over-capacity backend",
				"name", back.Name,
				"req_id", GetReqID(ctx),
				"auth", GetAuthCtx(ctx),
			)
			continue
		}
		if err != nil {
			log.Warn(
				"error dialing ws backend",
				"name", back.Name,
				"req_id", GetReqID(ctx),
				"auth", GetAuthCtx(ctx),
				"err", err,
			)
			continue
		}
		return proxier, nil
	}

	return nil, ErrNoBackends
}

func weightedShuffle(backends []*Backend) {
	weight := func(i int) float64 {
		return float64(backends[i].weight)
	}

	weightedshuffle.ShuffleInplace(backends, weight, nil)
}

func (bg *BackendGroup) orderedBackendsForRequest() []*Backend {
	if bg.Consensus != nil {
		return bg.loadBalancedConsensusGroup()
	} else {
		healthy := make([]*Backend, 0, len(bg.Backends))
		unhealthy := make([]*Backend, 0, len(bg.Backends))
		for _, be := range bg.Backends {
			if be.IsHealthy() {
				healthy = append(healthy, be)
			} else {
				unhealthy = append(unhealthy, be)
			}
		}
		if bg.WeightedRouting {
			weightedShuffle(healthy)
			weightedShuffle(unhealthy)
		}
		return append(healthy, unhealthy...)
	}
}

func (bg *BackendGroup) loadBalancedConsensusGroup() []*Backend {
	cg := bg.Consensus.GetConsensusGroup()

	backendsHealthy := make([]*Backend, 0, len(cg))
	backendsDegraded := make([]*Backend, 0, len(cg))
	// separate into healthy, degraded and unhealthy backends
	for _, be := range cg {
		// unhealthy are filtered out and not attempted
		if !be.IsHealthy() {
			continue
		}
		if be.IsDegraded() {
			backendsDegraded = append(backendsDegraded, be)
			continue
		}
		backendsHealthy = append(backendsHealthy, be)
	}

	// shuffle both slices
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	r.Shuffle(len(backendsHealthy), func(i, j int) {
		backendsHealthy[i], backendsHealthy[j] = backendsHealthy[j], backendsHealthy[i]
	})
	r.Shuffle(len(backendsDegraded), func(i, j int) {
		backendsDegraded[i], backendsDegraded[j] = backendsDegraded[j], backendsDegraded[i]
	})

	if bg.WeightedRouting {
		weightedShuffle(backendsHealthy)
	}

	// healthy are put into a priority position
	// degraded backends are used as fallback
	backendsHealthy = append(backendsHealthy, backendsDegraded...)

	return backendsHealthy
}

func (bg *BackendGroup) Shutdown() {
	if bg.Consensus != nil {
		bg.Consensus.Shutdown()
	}
}

func calcBackoff(i int) time.Duration {
	jitter := float64(rand.Int63n(250))
	ms := math.Min(math.Pow(2, float64(i))*1000+jitter, 3000)
	return time.Duration(ms) * time.Millisecond
}

type WSProxier struct {
	backend         *Backend
	clientConn      *websocket.Conn
	clientConnMu    sync.Mutex
	backendConn     *websocket.Conn
	backendConnMu   sync.Mutex
	methodWhitelist *StringSet
	readTimeout     time.Duration
	writeTimeout    time.Duration
	server          *Server
}

func NewWSProxier(backend *Backend, clientConn, backendConn *websocket.Conn, methodWhitelist *StringSet, server *Server) *WSProxier {
	return &WSProxier{
		backend:         backend,
		clientConn:      clientConn,
		backendConn:     backendConn,
		methodWhitelist: methodWhitelist,
		readTimeout:     defaultWSReadTimeout,
		writeTimeout:    defaultWSWriteTimeout,
		server:          server,
	}
}

func (w *WSProxier) Proxy(ctx context.Context) error {
	errC := make(chan error, 2)
	go w.clientPump(ctx, errC)
	go w.backendPump(ctx, errC)
	err := <-errC
	w.close()
	return err
}

// readClientMessage is ReadMessage with the size limit applied to the
// decompressed message. gorilla's read limit only counts wire bytes, so with
// permessage-deflate a small frame could otherwise expand without bound.
func (w *WSProxier) readClientMessage() (int, []byte, error) {
	msgType, r, err := w.clientConn.NextReader()
	if err != nil {
		return msgType, nil, err
	}
	limit := int64(defaultBodySizeLimit)
	if w.server != nil && w.server.maxBodySize > 0 {
		limit = w.server.maxBodySize
	}
	msg, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return msgType, nil, err
	}
	if int64(len(msg)) > limit {
		_ = w.clientConn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseMessageTooBig, ""), time.Now().Add(time.Second))
		return msgType, nil, websocket.ErrReadLimit
	}
	return msgType, msg, nil
}

func (w *WSProxier) clientPump(ctx context.Context, errC chan error) {
	for {
		// Block until we get a message.
		msgType, msg, err := w.readClientMessage()
		if err != nil {
			if err := w.writeBackendConn(websocket.CloseMessage, formatWSError(err)); err != nil {
				log.Error("error writing backendConn message", "err", err)
				errC <- err
				return
			}
		}

		RecordWSMessage(ctx, w.backend.Name, SourceClient)

		// Route control messages to the backend. These don't
		// count towards the total RPC requests count.
		if msgType != websocket.TextMessage && msgType != websocket.BinaryMessage {
			err := w.writeBackendConn(msgType, msg)
			if err != nil {
				errC <- err
				return
			}
			continue
		}

		rpcRequestsTotal.Inc()

		// Don't bother sending invalid requests to the backend,
		// just handle them here.
		req, err := w.prepareClientMsg(msg)
		if err != nil {
			var id json.RawMessage
			method := MethodUnknown
			if req != nil {
				id = req.ID
				method = req.Method
			}
			log.Info(
				"error preparing client message",
				"auth", GetAuthCtx(ctx),
				"req_id", GetReqID(ctx),
				"err", err,
			)
			msg = mustMarshalJSON(NewRPCErrorRes(id, err))
			RecordRPCError(ctx, BackendProxyd, method, err)

			// Send error response to client
			err = w.writeClientConn(msgType, msg)
			if err != nil {
				errC <- err
				return
			}
			continue
		}

		// Log WebSocket request information
		w.server.LogRequestInfo(ctx, req, "websocket")

		// Log transaction details if from/to matches a watched address
		w.server.LogWatchedAddressTransaction(ctx, req)

		// Send eth_accounts requests directly to the client
		if req.Method == "eth_accounts" {
			msg = mustMarshalJSON(NewRPCRes(req.ID, emptyArrayResponse))
			RecordRPCForward(ctx, BackendProxyd, "eth_accounts", RPCRequestSourceWS)
			err = w.writeClientConn(msgType, msg)
			if err != nil {
				errC <- err
				return
			}
			continue
		}

		// Check for sanctioned addresses
		if err := w.server.CheckSanctionedAddresses(ctx, req); err != nil {
			log.Info(
				"request involves sanctioned address",
				"auth", GetAuthCtx(ctx),
				"req_id", GetReqID(ctx),
				"err", err,
			)
			msg = mustMarshalJSON(NewRPCErrorRes(req.ID, err))
			RecordRPCError(ctx, BackendProxyd, req.Method, err)
			err = w.writeClientConn(msgType, msg)
			if err != nil {
				errC <- err
				return
			}
			continue
		}

		RecordRPCForward(ctx, w.backend.Name, req.Method, RPCRequestSourceWS)
		log.Info(
			"forwarded WS message to backend",
			"method", req.Method,
			"auth", GetAuthCtx(ctx),
			"req_id", GetReqID(ctx),
		)

		err = w.writeBackendConn(msgType, msg)
		if err != nil {
			errC <- err
			return
		}
	}
}

func (w *WSProxier) backendPump(ctx context.Context, errC chan error) {
	for {
		// Block until we get a message.
		msgType, msg, err := w.backendConn.ReadMessage()
		if err != nil {
			if err := w.writeClientConn(websocket.CloseMessage, formatWSError(err)); err != nil {
				log.Error("error writing clientConn message", "err", err)
				errC <- err
				return
			}
		}

		RecordWSMessage(ctx, w.backend.Name, SourceBackend)

		// Route control messages directly to the client.
		if msgType != websocket.TextMessage && msgType != websocket.BinaryMessage {
			err := w.writeClientConn(msgType, msg)
			if err != nil {
				errC <- err
				return
			}
			continue
		}

		res, err := w.parseBackendMsg(msg)
		if err != nil {
			var id json.RawMessage
			if res != nil {
				id = res.ID
			}
			msg = mustMarshalJSON(NewRPCErrorRes(id, err))
			log.Info("backend responded with error", "err", err)
		} else {
			if res.IsError() {
				log.Info(
					"backend responded with RPC error",
					"code", res.Error.Code,
					"msg", res.Error.Message,
					"source", "ws",
					"auth", GetAuthCtx(ctx),
					"req_id", GetReqID(ctx),
				)
				RecordRPCError(ctx, w.backend.Name, MethodUnknown, res.Error)
			} else {
				log.Info(
					"forwarded WS message to client",
					"auth", GetAuthCtx(ctx),
					"req_id", GetReqID(ctx),
				)
			}
		}

		err = w.writeClientConn(msgType, msg)
		if err != nil {
			errC <- err
			return
		}
	}
}

func (w *WSProxier) close() {
	w.clientConn.Close()
	w.backendConn.Close()
	activeBackendWsConnsGauge.WithLabelValues(w.backend.Name).Dec()
}

func (w *WSProxier) prepareClientMsg(msg []byte) (*RPCReq, error) {
	req, err := ParseRPCReq(msg)
	if err != nil {
		return nil, err
	}

	if !w.methodWhitelist.Has(req.Method) {
		return req, unsupportedMethodError(req.Method)
	}

	return req, nil
}

func (w *WSProxier) parseBackendMsg(msg []byte) (*RPCRes, error) {
	res, err := ParseRPCRes(bytes.NewReader(msg))
	if err != nil {
		log.Warn("error parsing RPC response", "source", "ws", "err", err)
		return res, ErrBackendBadResponse
	}
	return res, nil
}

func (w *WSProxier) writeClientConn(msgType int, msg []byte) error {
	w.clientConnMu.Lock()
	defer w.clientConnMu.Unlock()
	if err := w.clientConn.SetWriteDeadline(time.Now().Add(w.writeTimeout)); err != nil {
		log.Error("ws client write timeout", "err", err)
		return err
	}
	err := w.clientConn.WriteMessage(msgType, msg)
	return err
}

func (w *WSProxier) writeBackendConn(msgType int, msg []byte) error {
	w.backendConnMu.Lock()
	defer w.backendConnMu.Unlock()
	if err := w.backendConn.SetWriteDeadline(time.Now().Add(w.writeTimeout)); err != nil {
		log.Error("ws backend write timeout", "err", err)
		return err
	}
	err := w.backendConn.WriteMessage(msgType, msg)
	return err
}

func mustMarshalJSON(in interface{}) []byte {
	out, err := json.Marshal(in)
	if err != nil {
		panic(err)
	}
	return out
}

func formatWSError(err error) []byte {
	m := websocket.FormatCloseMessage(websocket.CloseNormalClosure, fmt.Sprintf("%v", err))
	if e, ok := err.(*websocket.CloseError); ok {
		if e.Code != websocket.CloseNoStatusReceived {
			m = websocket.FormatCloseMessage(e.Code, e.Text)
		}
	}
	return m
}

func sleepContext(ctx context.Context, duration time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(duration):
	}
}

type LimitedHTTPClient struct {
	http.Client
	sem         *semaphore.Weighted
	backendName string
}

func (c *LimitedHTTPClient) DoLimited(req *http.Request) (*http.Response, error) {
	_, span := tracer.Start(req.Context(), "DoLimitedFunction")
	defer span.End()

	if err := c.sem.Acquire(req.Context(), 1); err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, ErrContextCanceled
		}
		tooManyRequestErrorsTotal.WithLabelValues(c.backendName).Inc()
		return nil, wrapErr(err, "too many requests")
	}
	defer c.sem.Release(1)
	return c.Do(req)
}

func RecordBatchRPCError(ctx context.Context, backendName string, reqs []*RPCReq, err error) {
	for _, req := range reqs {
		RecordRPCError(ctx, backendName, req.Method, err)
	}
}

func MaybeRecordErrorsInRPCRes(ctx context.Context, backendName string, reqs []*RPCReq, resBatch []*RPCRes) {
	log.Debug("forwarded RPC request",
		"backend", backendName,
		"auth", GetAuthCtx(ctx),
		"req_id", GetReqID(ctx),
		"batch_size", len(reqs),
	)

	var lastError *RPCErr
	for i, res := range resBatch {
		if res.IsError() {
			lastError = res.Error
			RecordRPCError(ctx, backendName, reqs[i].Method, res.Error)
		}
	}

	if lastError != nil {
		log.Info(
			"backend responded with RPC error",
			"backend", backendName,
			"last_error_code", lastError.Code,
			"last_error_msg", lastError.Message,
			"req_id", GetReqID(ctx),
			"source", "rpc",
			"auth", GetAuthCtx(ctx),
		)
	}
}

func RecordBatchRPCForward(ctx context.Context, backendName string, reqs []*RPCReq, source string) {
	for _, req := range reqs {
		RecordRPCForward(ctx, backendName, req.Method, source)
	}
}

func (b *Backend) ClearSlidingWindows() {
	b.intermittentErrorsSlidingWindow.Clear()
	b.networkRequestsSlidingWindow.Clear()
}

func stripXFF(xff string) string {
	ipList := strings.Split(xff, ",")
	return strings.TrimSpace(ipList[0])
}

type BackendGroupRPCResponse struct {
	RPCRes   []*RPCRes
	ServedBy string
	error    error
}

func (bg *BackendGroup) ForwardRequestToBackendGroup(
	rpcReqs []*RPCReq,
	backends []*Backend,
	ctx context.Context,
	isBatch bool,
) *BackendGroupRPCResponse {
	var lastArchiveRequiredResponse *BackendGroupRPCResponse

	for _, back := range backends {
		res := make([]*RPCRes, 0)
		var err error

		servedBy := fmt.Sprintf("%s/%s", bg.Name, back.Name)

		if len(rpcReqs) > 0 {

			res, err = back.Forward(ctx, rpcReqs, isBatch)

			if errors.Is(err, ErrConsensusGetReceiptsCantBeBatched) ||
				errors.Is(err, ErrConsensusGetReceiptsInvalidTarget) ||
				errors.Is(err, ErrMethodNotWhitelisted) ||
				// the client cancelled the request: nothing is wrong with our
				// backends, so don't try the rest or mark it unserviceable
				errors.Is(err, ErrContextCanceled) {
				return &BackendGroupRPCResponse{
					RPCRes:   nil,
					ServedBy: "",
					error:    err,
				}
			}
			if errors.Is(err, ErrBackendResponseTooLarge) {
				return &BackendGroupRPCResponse{
					RPCRes:   nil,
					ServedBy: "",
					error:    err,
				}
			}
			if errors.Is(err, ErrBackendOffline) {
				log.Warn(
					"skipping offline backend",
					"name", back.Name,
					"auth", GetAuthCtx(ctx),
					"req_id", GetReqID(ctx),
				)
				continue
			}
			if errors.Is(err, ErrBackendOverCapacity) {
				log.Warn(
					"skipping over-capacity backend",
					"name", back.Name,
					"auth", GetAuthCtx(ctx),
					"req_id", GetReqID(ctx),
				)
				continue
			}
			if err != nil {
				log.Error(
					"error forwarding request to backend",
					"name", back.Name,
					"req_id", GetReqID(ctx),
					"auth", GetAuthCtx(ctx),
					"err", err,
				)
				continue
			}
		}

		// Check if any response contains an error indicating archive data is required
		if containsArchiveRequiredError(res) {
			log.Warn(
				"backend returned error requiring archive data, will try next backend",
				"name", back.Name,
				"req_id", GetReqID(ctx),
				"auth", GetAuthCtx(ctx),
			)

			// Store this response in case we need to return it later
			lastArchiveRequiredResponse = &BackendGroupRPCResponse{
				RPCRes:   res,
				ServedBy: servedBy,
				error:    nil,
			}

			// Archive-required errors should try other backends
			// Archive nodes may have different retention policies
			continue
		}

		// Check if response contains empty receipt arrays that may indicate missing archive data
		if containsEmptyReceiptResponse(rpcReqs, res) {
			log.Warn(
				"backend returned empty receipt array, will try next backend",
				"name", back.Name,
				"req_id", GetReqID(ctx),
				"auth", GetAuthCtx(ctx),
			)
			lastArchiveRequiredResponse = &BackendGroupRPCResponse{
				RPCRes:   res,
				ServedBy: servedBy,
				error:    nil,
			}
			continue
		}

		return &BackendGroupRPCResponse{
			RPCRes:   res,
			ServedBy: servedBy,
			error:    nil,
		}
	}

	// If we have an archive-required error response but no archive backend could handle it,
	// try with archive backends only
	if lastArchiveRequiredResponse != nil {
		log.Info(
			"retrying request with archive backends only due to archive-required error",
			"req_id", GetReqID(ctx),
			"auth", GetAuthCtx(ctx),
		)

		// Get archive backends
		var archiveBackends []*Backend
		for _, backend := range bg.Backends {
			if backend.archive {
				archiveBackends = append(archiveBackends, backend)
			}
		}
		if bg.Consensus != nil {
			archiveBackends = filterByMaxBlocksBack(rpcReqs, archiveBackends, uint64(bg.Consensus.GetLatestBlockNumber()))
		}

		// Try archive backends
		for _, back := range archiveBackends {
			res := make([]*RPCRes, 0)
			var err error

			servedBy := fmt.Sprintf("%s/%s", bg.Name, back.Name)

			if len(rpcReqs) > 0 {
				res, err = back.Forward(ctx, rpcReqs, isBatch)

				if errors.Is(err, ErrBackendOffline) {
					log.Warn(
						"skipping offline archive backend",
						"name", back.Name,
						"auth", GetAuthCtx(ctx),
						"req_id", GetReqID(ctx),
					)
					continue
				}
				if errors.Is(err, ErrBackendOverCapacity) {
					log.Warn(
						"skipping over-capacity archive backend",
						"name", back.Name,
						"auth", GetAuthCtx(ctx),
						"req_id", GetReqID(ctx),
					)
					continue
				}
				if err != nil {
					log.Error(
						"error forwarding request to archive backend",
						"name", back.Name,
						"req_id", GetReqID(ctx),
						"auth", GetAuthCtx(ctx),
						"err", err,
					)
					continue
				}
			}

			// Check if this archive backend also returned an archive-required error
			if containsArchiveRequiredError(res) {
				log.Warn(
					"archive backend also returned archive-required error, trying next archive backend",
					"name", back.Name,
					"req_id", GetReqID(ctx),
					"auth", GetAuthCtx(ctx),
				)
				continue
			}

			// Check if this archive backend returned empty receipt arrays
			if containsEmptyReceiptResponse(rpcReqs, res) {
				log.Warn(
					"archive backend also returned empty receipt array, trying next archive backend",
					"name", back.Name,
					"req_id", GetReqID(ctx),
					"auth", GetAuthCtx(ctx),
				)
				continue
			}

			log.Info(
				"successfully served request with archive backend after archive-required error",
				"name", back.Name,
				"req_id", GetReqID(ctx),
				"auth", GetAuthCtx(ctx),
			)

			// Record successful retry
			RecordMissingTrieNodeRetry(ctx, bg.Name, true)

			return &BackendGroupRPCResponse{
				RPCRes:   res,
				ServedBy: servedBy,
				error:    nil,
			}
		}

		// If no archive backend worked, return the original archive-required error response
		log.Warn(
			"no archive backend available to retry archive-required error",
			"req_id", GetReqID(ctx),
			"auth", GetAuthCtx(ctx),
		)

		// Record failed retry
		RecordMissingTrieNodeRetry(ctx, bg.Name, false)

		return lastArchiveRequiredResponse
	}

	return &BackendGroupRPCResponse{
		RPCRes:   nil,
		ServedBy: "",
		error:    ErrNoBackends,
	}

}

func OverrideResponses(res []*RPCRes, overriddenResponses []*indexedReqRes) []*RPCRes {
	for _, ov := range overriddenResponses {
		if len(res) > 0 {
			// insert ov.res at position ov.index
			res = append(res[:ov.index], append([]*RPCRes{ov.res}, res[ov.index:]...)...)
		} else {
			res = append(res, ov.res)
		}
	}
	return res
}

func (bg *BackendGroup) OverwriteConsensusResponses(rpcReqs []*RPCReq, overriddenResponses []*indexedReqRes, rewrittenReqs []*RPCReq) ([]*RPCReq, []*indexedReqRes) {
	rctx := RewriteContext{
		latest:        bg.Consensus.GetLatestBlockNumber(),
		safe:          bg.Consensus.GetSafeBlockNumber(),
		finalized:     bg.Consensus.GetFinalizedBlockNumber(),
		maxBlockRange: bg.Consensus.maxBlockRange,
		maxBlocksBack: bg.Consensus.maxBlocksBack,
	}

	for i, req := range rpcReqs {
		res := RPCRes{JSONRPC: JSONRPCVersion, ID: req.ID}
		result, err := RewriteTags(rctx, req, &res, bg.SkipEIP1898)
		switch result {
		case RewriteOverrideError:
			overriddenResponses = append(overriddenResponses, &indexedReqRes{
				index: i,
				req:   req,
				res:   &res,
			})
			if errors.Is(err, ErrRewriteBlockOutOfRange) {
				res.Error = ErrBlockOutOfRange
			} else if errors.Is(err, ErrRewriteRangeTooLarge) {
				res.Error = ErrInvalidParams(
					fmt.Sprintf("block range greater than %d max", rctx.maxBlockRange),
				)
			} else if errors.Is(err, ErrRewriteBlockTooOld) {
				res.Error = ErrInvalidParams(
					fmt.Sprintf("block is more than %d blocks behind head", rctx.maxBlocksBack),
				)
			} else {
				res.Error = ErrParseErr
			}
		case RewriteOverrideResponse:
			overriddenResponses = append(overriddenResponses, &indexedReqRes{
				index: i,
				req:   req,
				res:   &res,
			})
		case RewriteOverrideRequest, RewriteNone:
			rewrittenReqs = append(rewrittenReqs, req)
		}
	}
	return rewrittenReqs, overriddenResponses
}

// extractBlockParameter extracts a block parameter string from various formats
func extractBlockParameter(param interface{}) string {
	// Direct string parameter
	if blockParamStr, ok := param.(string); ok {
		return blockParamStr
	}

	// Object parameter with blockNumber field
	if blockParamMap, ok := param.(map[string]interface{}); ok {
		if blockNumber, exists := blockParamMap["blockNumber"]; exists {
			if blockNumStr, ok := blockNumber.(string); ok {
				return blockNumStr
			}
		}
	}

	return ""
}

// requiresArchiveForBlock determines if a block parameter requires an archive node.
// archiveBlockThreshold specifies how many blocks from head are considered "old" enough
// to require archive data. If 0, defaults to blocksInStateFullNode (128).
func requiresArchiveForBlock(blockParam string, latestBlockNumber hexutil.Uint64, archiveBlockThreshold uint64) bool {
	if blockParam == "earliest" {
		return true
	}
	if blockParam == "pending" || blockParam == "latest" {
		return false
	}
	if strings.HasPrefix(blockParam, "0x") {
		blockNum, ok := new(big.Int).SetString(blockParam[2:], 16)
		if !ok {
			return false // invalid hex
		}
		threshold := archiveBlockThreshold
		if threshold == 0 {
			threshold = blocksInStateFullNode
		}
		latestBlock := uint64(latestBlockNumber)
		if latestBlock > 0 && blockNum.Uint64() <= latestBlock-threshold {
			return true
		}
	}
	return false
}

// getLogsRequiresArchive reports whether an eth_getLogs request must be served by an
// archive backend: either it pins a blockHash (not bounded by number) or its oldest
// bound (fromBlock) is far enough behind head to require archive data. fromBlock/toBlock
// tags are already resolved to block numbers by the request rewriter at this point.
func getLogsRequiresArchive(req *RPCReq, latestBlockNumber hexutil.Uint64, archiveBlockThreshold uint64) bool {
	var params []map[string]interface{}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		// Fail safe: if the bounds can't be parsed, route to archive rather than risk
		// serving an old (pruned) range from a full node that returns a silent empty set.
		return true
	}
	if len(params) == 0 {
		return false
	}
	filter := params[0]
	if _, ok := filter["blockHash"]; ok {
		return true
	}
	// fromBlock is the oldest bound; if it requires archive, the whole query does.
	return requiresArchiveForBlock(extractBlockParameter(filter["fromBlock"]), latestBlockNumber, archiveBlockThreshold)
}

// oldestRequestedBlock returns the oldest block number named by the requests: the block
// parameter of blockParamIndex methods and eth_getLogs fromBlock ("earliest" counts as 0).
// Block hashes and "pending" are ignored; in consensus groups latest/safe/finalized have
// already been rewritten to numbers.
func oldestRequestedBlock(reqs []*RPCReq) (uint64, bool) {
	oldest, found := uint64(0), false
	for _, req := range reqs {
		var param interface{}
		if req.Method == "eth_getLogs" {
			var params []map[string]interface{}
			if json.Unmarshal(req.Params, &params) != nil || len(params) == 0 {
				continue
			}
			param = params[0]["fromBlock"]
		} else if idx, ok := blockParamIndex[req.Method]; ok {
			var params []interface{}
			if json.Unmarshal(req.Params, &params) != nil || len(params) <= idx {
				continue
			}
			param = params[idx]
		} else {
			continue
		}

		var n uint64
		switch s := extractBlockParameter(param); {
		case s == "earliest":
			n = 0
		case strings.HasPrefix(s, "0x"):
			v, err := strconv.ParseUint(s[2:], 16, 64)
			if err != nil {
				continue
			}
			n = v
		default:
			continue
		}
		if !found || n < oldest {
			oldest, found = n, true
		}
	}
	return oldest, found
}

// filterByMaxBlocksBack drops backends whose max_blocks_back window doesn't reach the
// oldest block the requests read. If no backend is left the list is returned unchanged,
// as for the archive filter. Requests without a block number aren't filtered; an
// out-of-window answer is then caught by containsArchiveRequiredError and retried.
func filterByMaxBlocksBack(reqs []*RPCReq, backends []*Backend, latest uint64) []*Backend {
	limited := false
	for _, b := range backends {
		limited = limited || b.maxBlocksBack > 0
	}
	if !limited {
		return backends
	}
	oldest, ok := oldestRequestedBlock(reqs)
	if !ok {
		return backends
	}
	var eligible []*Backend
	for _, b := range backends {
		if b.maxBlocksBack == 0 || latest <= oldest || latest-oldest <= b.maxBlocksBack {
			eligible = append(eligible, b)
		}
	}
	if len(eligible) == 0 {
		return backends
	}
	return eligible
}

// receiptMethods maps RPC methods that return receipt arrays.
// When these return an empty array for an old block, it likely means the backend
// has pruned the data and we should retry on archive backends.
var receiptMethods = map[string]bool{
	"eth_getBlockReceipts": true,
	"debug_getRawReceipts": true,
}

// containsEmptyReceiptResponse checks if any receipt method returned an empty array result.
// Non-archive backends may return "result": [] (valid JSON-RPC success) for old blocks
// instead of an error, which causes op-node to fail with "got 0 receipts but expected N".
func containsEmptyReceiptResponse(rpcReqs []*RPCReq, rpcRes []*RPCRes) bool {
	if len(rpcReqs) != len(rpcRes) {
		return false
	}
	for i, req := range rpcReqs {
		if req == nil || rpcRes[i] == nil {
			continue
		}
		if !receiptMethods[req.Method] {
			continue
		}
		res := rpcRes[i]
		if res.IsError() {
			continue
		}
		// After json.Unmarshal into interface{}, an empty JSON array becomes []interface{}{}
		if arr, ok := res.Result.([]interface{}); ok && len(arr) == 0 {
			return true
		}
	}
	return false
}

// containsArchiveRequiredError checks if any RPC response contains an error that indicates
// archive data is needed. This includes:
// - "missing trie node" - node doesn't have the historical state
// - "old data not available due to pruning" - data has been pruned
// - "root hash mismatch witnessTrieRootHash" - witness trie root hash mismatch
// - "no transactions snapshot file" - backend doesn't have transaction snapshot for the block
// - "historical state <root> is not available" - geth path-scheme node asked beyond --history.state
func containsArchiveRequiredError(responses []*RPCRes) bool {
	for _, res := range responses {
		if res != nil && res.IsError() && res.Error != nil {
			// error.data is raw JSON (usually a quoted string); substring matching still works on it
			data := string(res.Error.Data)
			// Check both the message and data fields for errors requiring archive data
			if strings.Contains(res.Error.Message, "missing trie node") ||
				strings.Contains(data, "missing trie node") ||
				strings.Contains(res.Error.Message, "old data not available due to pruning") ||
				strings.Contains(data, "old data not available due to pruning") ||
				strings.Contains(res.Error.Message, "root hash mismatch witnessTrieRootHash") ||
				strings.Contains(data, "root hash mismatch witnessTrieRootHash") ||
				strings.Contains(res.Error.Message, "distance to target block exceeds maximum proof window") ||
				strings.Contains(data, "distance to target block exceeds maximum proof window") ||
				strings.Contains(res.Error.Message, "No state available for block") ||
				strings.Contains(data, "No state available for block") ||
				strings.Contains(res.Error.Message, "block number is in the future") ||
				strings.Contains(data, "block number is in the future") ||
				strings.Contains(res.Error.Message, "data before") && strings.Contains(res.Error.Message, "not available") ||
				strings.Contains(data, "data before") && strings.Contains(data, "not available") ||
				strings.Contains(res.Error.Message, "state at block") && strings.Contains(res.Error.Message, "is pruned") ||
				strings.Contains(data, "state at block") && strings.Contains(data, "is pruned") ||
				strings.Contains(res.Error.Message, "got 0 receipts") && strings.Contains(res.Error.Message, "expected") ||
				strings.Contains(data, "got 0 receipts") && strings.Contains(data, "expected") ||
				strings.Contains(res.Error.Message, "received 0 receipts") && strings.Contains(res.Error.Message, "expected") ||
				strings.Contains(data, "received 0 receipts") && strings.Contains(data, "expected") ||
				strings.Contains(res.Error.Message, "no transactions snapshot file") ||
				strings.Contains(data, "no transactions snapshot file") ||
				strings.Contains(res.Error.Message, "historical state") && strings.Contains(res.Error.Message, "is not available") ||
				strings.Contains(data, "historical state") && strings.Contains(data, "is not available") ||
				strings.Contains(res.Error.Message, "State proofs at historical block") && strings.Contains(res.Error.Message, "are not supported") ||
				strings.Contains(data, "State proofs at historical block") && strings.Contains(data, "are not supported") {
				return true
			}
		}
	}
	return false
}
