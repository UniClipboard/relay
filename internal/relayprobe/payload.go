// SPDX-License-Identifier: AGPL-3.0-only

package relayprobe

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"image"
	"image/png"
	"time"

	"github.com/uniclipboard/relay/internal/relaycrypto"
)

// Keys exist only in the probe process. Reuse one isolated mailbox per node.
type identity ed25519.PrivateKey

func newIdentity() identity {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic("cannot generate synthetic identity")
	}
	return identity(key)
}

func (i identity) Public() []byte   { return ed25519.PrivateKey(i).Public().(ed25519.PublicKey) }
func (i identity) DeviceID() string { return relaycrypto.DeviceID(i.Public()) }
func (i identity) SignRelayEnvelope(b []byte) []byte {
	return ed25519.Sign(ed25519.PrivateKey(i), append([]byte("unic/relay-envelope-sig/v1\x00"), b...))
}
func (i identity) SignRelayAuth(b []byte) []byte {
	return ed25519.Sign(ed25519.PrivateKey(i), append([]byte("unic/relay-auth/v1\x00"), b...))
}
func (i identity) RelayX25519Key() (*ecdh.PrivateKey, error) {
	return relaycrypto.Ed25519SeedToX25519(ed25519.PrivateKey(i).Seed())
}

type sample struct {
	flow  string
	plain []byte
}

func samples(matrix bool) []sample {
	text := sample{"inline", bytes.Repeat([]byte("Relay E2E probe."), 8)}
	if !matrix {
		return []sample{text, {"object", randomBytes(4096)}}
	}
	// Noise and uncompressed rows produce real PNGs close to 16 KiB and 1 MiB.
	return []sample{text, {"png_small", grayPNG(128)}, {"png_large", grayPNG(1024)},
		{"file_small", randomBytes(32 << 10)}, {"file_large", randomBytes(5 << 20)}}
}

func grayPNG(n int) []byte {
	img := image.NewGray(image.Rect(0, 0, n, n))
	rand.Read(img.Pix)
	var out bytes.Buffer
	encoder := png.Encoder{CompressionLevel: png.NoCompression}
	if encoder.Encode(&out, img) != nil {
		panic("cannot encode synthetic PNG")
	}
	return out.Bytes()
}

func randomBytes(size int) []byte {
	b := make([]byte, size)
	rand.Read(b)
	return b
}

func (t *Target) seal(data []byte) (relaycrypto.Envelope, [][]byte, error) {
	id := hex.EncodeToString(randomBytes(16))
	cek := randomBytes(relaycrypto.CEKSize)
	size, count, err := relaycrypto.ChunkParams(int64(len(data)))
	if err != nil {
		return relaycrypto.Envelope{}, nil, err
	}
	cipher, err := relaycrypto.NewChunkCipher(cek, id, t.sender.DeviceID(), t.owner.DeviceID(), count)
	if err != nil {
		return relaycrypto.Envelope{}, nil, err
	}
	chunks := make([][]byte, count)
	hashes := make([][32]byte, count)
	for i := range chunks {
		chunks[i], hashes[i], err = cipher.SealChunk(i, data[i*size:min((i+1)*size, len(data))])
		if err != nil {
			return relaycrypto.Envelope{}, nil, err
		}
	}
	now := time.Now()
	envelope, err := relaycrypto.SealEnvelope(t.sender, relaycrypto.SealEnvelopeInput{
		RelayOrigin: t.origin, TransferID: id, RecipientPK: t.owner.Public(),
		CreatedMs: now.UnixMilli(), ExpiresMs: now.Add(2 * time.Minute).UnixMilli(),
		ChunkSize: size, TotalChunks: count, TotalCiphertextBytes: int64(len(data) + count*relaycrypto.GCMTagSize),
		ChunkHashes: hashes, CEK: cek,
	})
	return envelope, chunks, err
}

func (t *Target) verify(envelope relaycrypto.Envelope, chunks [][]byte, want []byte) bool {
	verified, err := relaycrypto.VerifyEnvelope(t.origin, envelope, t.owner.DeviceID(), t.sender.Public(), time.Now())
	if err != nil || len(chunks) != len(verified.ChunkHashes) {
		return false
	}
	key, err := relaycrypto.OpenCEK(t.owner, t.origin, verified)
	if err != nil {
		return false
	}
	cipher, err := relaycrypto.NewChunkCipher(key, envelope.TransferID, envelope.SenderID, envelope.RecipientID, len(chunks))
	if err != nil {
		return false
	}
	for i, chunk := range chunks {
		plain, err := cipher.OpenChunk(i, chunk, verified.ChunkHashes[i])
		if err != nil || len(plain) == 0 || !bytes.HasPrefix(want, plain) {
			return false
		}
		want = want[len(plain):]
	}
	return len(want) == 0
}
