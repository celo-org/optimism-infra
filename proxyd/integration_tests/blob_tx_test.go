package integration_tests

import (
	"fmt"
	"math/big"
	"net/http"
	"os"
	"testing"

	"github.com/ethereum-optimism/infra/proxyd"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/kzg4844"
	"github.com/holiman/uint256"
	"github.com/stretchr/testify/require"
)

// signedBlobTx returns a signed blob transaction in its network encoding, with its
// sidecar. Version 0 carries one proof per blob (EIP-4844), version 1 carries the
// cell proofs of EIP-7594 (PeerDAS), which op-batcher builds from Fusaka on.
func signedBlobTx(t *testing.T, version byte, numBlobs int) []byte {
	t.Helper()
	key, err := crypto.GenerateKey()
	require.NoError(t, err)

	blobs := make([]kzg4844.Blob, numBlobs)
	var commitments []kzg4844.Commitment
	var proofs []kzg4844.Proof
	for i := range blobs {
		blobs[i][1] = byte(i + 1)
		commitment, err := kzg4844.BlobToCommitment(&blobs[i])
		require.NoError(t, err)
		commitments = append(commitments, commitment)
		if version == types.BlobSidecarVersion1 {
			cellProofs, err := kzg4844.ComputeCellProofs(&blobs[i])
			require.NoError(t, err)
			proofs = append(proofs, cellProofs...)
		} else {
			proof, err := kzg4844.ComputeBlobProof(&blobs[i], commitment)
			require.NoError(t, err)
			proofs = append(proofs, proof)
		}
	}
	sidecar := types.NewBlobTxSidecar(version, blobs, commitments, proofs)

	chainID := big.NewInt(11155111)
	tx, err := types.SignNewTx(key, types.NewCancunSigner(chainID), &types.BlobTx{
		ChainID:    uint256.MustFromBig(chainID),
		Nonce:      1,
		GasTipCap:  uint256.NewInt(1e9),
		GasFeeCap:  uint256.NewInt(2e9),
		Gas:        21000,
		To:         common.HexToAddress("0xff00000000000000000000000000000011155420"),
		BlobFeeCap: uint256.NewInt(1e9),
		BlobHashes: sidecar.BlobHashes(),
		Sidecar:    sidecar,
	})
	require.NoError(t, err)
	raw, err := tx.MarshalBinary()
	require.NoError(t, err)
	return raw
}

// TestBlobTransactionsForwarded checks that proxyd decodes blob transactions, which it
// does for every eth_sendRawTransaction, and forwards them. A proxyd whose go-ethereum
// predates cell proofs answers 400 to the version 1 sidecars, and a batcher behind it
// cannot post blobs.
func TestBlobTransactionsForwarded(t *testing.T) {
	goodBackend := NewMockBackend(SingleResponseHandler(200, dummyRes))
	defer goodBackend.Close()
	require.NoError(t, os.Setenv("GOOD_BACKEND_RPC_URL", goodBackend.URL()))

	config := ReadConfig("blob_tx")
	client := NewProxydClient("http://127.0.0.1:8545")
	_, shutdown, err := proxyd.Start(config)
	require.NoError(t, err)
	defer shutdown()

	tests := []struct {
		name     string
		version  byte
		numBlobs int
	}{
		{"cell proofs, one blob", types.BlobSidecarVersion1, 1},
		{"cell proofs, six blobs", types.BlobSidecarVersion1, 6},
		{"blob proofs, one blob", types.BlobSidecarVersion0, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			goodBackend.Reset()
			raw := signedBlobTx(t, tt.version, tt.numBlobs)
			body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":["%s"]}`, hexutil.Encode(raw))

			res, code, err := client.SendRequest([]byte(body))
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, code, string(res))
			RequireEqualJSON(t, []byte(dummyRes), res)
			require.Len(t, goodBackend.Requests(), 1)
		})
	}
}
