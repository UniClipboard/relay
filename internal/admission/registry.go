// SPDX-License-Identifier: AGPL-3.0-only

package admission

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/uniclipboard/relay/internal/relaycrypto"
)

const (
	maxStateBytes          = 4 << 20
	maxRegistrations       = 4096
	maxDeviceRegistrations = 256
	maxNonces              = 4096
	maxDeviceNonces        = 256
	nonceLifetime          = 2*relaycrypto.OwnerAuthMaxSkew + time.Second
)

var (
	errUnavailable       = errors.New("admission store unavailable")
	errReplay            = errors.New("replayed nonce")
	errRateLimit         = errors.New("request rate limit reached")
	errRegistrationLimit = errors.New("registration limit reached")
	errConflict          = errors.New("node registration conflict")
	errNotFound          = errors.New("registration not found")
)

type registration struct {
	ID        string    `json:"registration_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type record struct {
	registration
	Owner string `json:"owner"`
	Role  string `json:"role"`
}

type snapshot struct {
	Generation    string                          `json:"generation"`
	Registrations map[string]record               `json:"registrations"`
	Nonces        map[string]map[string]time.Time `json:"nonces"`
}

type registry struct {
	dir        string
	generation string
	ttl        time.Duration
	lock       *os.File
	mu         sync.Mutex
	failed     bool
}

func openRegistry(dir, generation string, ttl time.Duration) (_ *registry, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errUnavailable
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errUnavailable
	}
	lock, err := lockDirectory(dir)
	if err != nil {
		return nil, errUnavailable
	}
	defer func() {
		if err != nil {
			_ = lock.Close()
		}
	}()
	s := &registry{dir: dir, generation: generation, ttl: ttl, lock: lock}
	state, err := s.read()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errUnavailable
	}
	if state.Generation != generation {
		state.Generation = generation
		state.Registrations = make(map[string]record)
	}
	if state.Nonces == nil {
		state.Nonces = make(map[string]map[string]time.Time)
	}
	if err := s.write(state); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *registry) read() (snapshot, error) {
	var state snapshot
	path := filepath.Join(s.dir, "state.json")
	info, err := os.Lstat(path)
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > maxStateBytes {
		return state, errUnavailable
	}
	file, err := os.Open(path)
	if err != nil {
		return state, err
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, maxStateBytes+1))
	if err != nil || len(body) > maxStateBytes || json.Unmarshal(body, &state) != nil {
		return state, errUnavailable
	}
	if state.Generation == "" || state.Registrations == nil || state.Nonces == nil ||
		len(state.Registrations) > maxRegistrations || len(state.Nonces) > maxNonces {
		return state, errUnavailable
	}
	return state, nil
}

func (s *registry) readCurrent() (snapshot, error) {
	if s.failed {
		return snapshot{}, errUnavailable
	}
	state, err := s.read()
	if err != nil || state.Generation != s.generation {
		return snapshot{}, errUnavailable
	}
	return state, nil
}

func (s *registry) write(state snapshot) (err error) {
	defer func() {
		if err != nil {
			// Fail closed when durable enrollment or revocation is unavailable.
			s.failed = true
		}
	}()
	tmp := filepath.Join(s.dir, ".state.pending")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errUnavailable
	}
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errUnavailable
	}
	defer os.Remove(tmp)
	encodeErr := json.NewEncoder(file).Encode(state)
	syncErr := file.Sync()
	closeErr := file.Close()
	if errors.Join(encodeErr, syncErr, closeErr) != nil {
		return errUnavailable
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, "state.json")); err != nil {
		return errUnavailable
	}
	if err := syncDirectory(s.dir); err != nil {
		return errUnavailable
	}
	return nil
}

func (s *registry) lookup(node string) (record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.readCurrent()
	if err != nil {
		return record{}, err
	}
	return state.Registrations[node], nil
}

func (s *registry) mutate(owner, nonce string, apply func(*snapshot, time.Time) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.readCurrent()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := state.consumeNonce(owner, nonce, now); err != nil {
		return err
	}
	for node, reg := range state.Registrations {
		if !now.Before(reg.ExpiresAt) {
			delete(state.Registrations, node)
		}
	}
	mutationErr := apply(&state, now)
	if err := s.write(state); err != nil {
		return err
	}
	return mutationErr
}

func (state *snapshot) consumeNonce(owner, nonce string, now time.Time) error {
	digest := sha256.Sum256([]byte(nonce))
	id := hex.EncodeToString(digest[:])
	var total int
	for device, entries := range state.Nonces {
		for id, expiry := range entries {
			if !now.Before(expiry) {
				delete(entries, id)
			}
		}
		if len(entries) == 0 {
			delete(state.Nonces, device)
		}
		total += len(entries)
	}
	entries := state.Nonces[owner]
	if _, used := entries[id]; used {
		return errReplay
	}
	if total >= maxNonces || len(entries) >= maxDeviceNonces {
		return errRateLimit
	}
	if entries == nil {
		entries = make(map[string]time.Time)
		state.Nonces[owner] = entries
	}
	entries[id] = now.Add(nonceLifetime)
	return nil
}

func (s *registry) enroll(owner, nonce, node, role string) (registration, error) {
	var result registration
	err := s.mutate(owner, nonce, func(state *snapshot, now time.Time) error {
		reg, exists := state.Registrations[node]
		if exists {
			if reg.Owner != owner || reg.Role != role {
				return errConflict
			}
			if reg.ExpiresAt.Sub(now) > s.ttl/2 {
				result = reg.registration
				return nil
			}
		} else {
			if len(state.Registrations) >= maxRegistrations || state.deviceFull(owner) {
				return errRegistrationLimit
			}
			var id [16]byte
			if _, err := rand.Read(id[:]); err != nil {
				return fmt.Errorf("generate registration identifier: %w", errUnavailable)
			}
			reg = record{registration: registration{ID: hex.EncodeToString(id[:])}, Owner: owner, Role: role}
		}
		reg.ExpiresAt = now.Add(s.ttl)
		state.Registrations[node] = reg
		result = reg.registration
		return nil
	})
	return result, err
}

func (state *snapshot) deviceFull(owner string) bool {
	var count int
	for _, reg := range state.Registrations {
		if reg.Owner == owner {
			count++
		}
	}
	return count >= maxDeviceRegistrations
}

func (s *registry) revoke(owner, nonce, id string) error {
	return s.mutate(owner, nonce, func(state *snapshot, _ time.Time) error {
		for node, reg := range state.Registrations {
			if reg.ID == id && reg.Owner == owner {
				delete(state.Registrations, node)
				return nil
			}
		}
		return errNotFound
	})
}
