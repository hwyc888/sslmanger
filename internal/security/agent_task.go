package security

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	AgentTaskSigningKeyFile = "task-signing.key"
	AgentTaskSigningProtocolHeader = "X-SSLGuard-Agent-Task-Signing"
	AgentTaskSigningProtocolVersion = "ed25519-v1"
)

type agentTaskSigningEnvelope struct {
	Version   int    `json:"version"`
	TaskID    string `json:"taskId"`
	AgentID   string `json:"agentId"`
	Kind      string `json:"kind"`
	Payload   string `json:"payload"`
	CreatedAt string `json:"createdAt"`
}

func GenerateAgentTaskSigningKey() (ed25519.PrivateKey, error) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Agent task signing key: %w", err)
	}
	return privateKey, nil
}

func EnsureAgentTaskSigningKey(dataDir string) (ed25519.PrivateKey, error) {
	path := filepath.Join(dataDir, AgentTaskSigningKeyFile)
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s must be a regular file", AgentTaskSigningKeyFile)
		}
		privateKey, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, readErr
		}
		parsed, parseErr := parseAgentTaskSigningPrivateKey(privateKey)
		if parseErr != nil {
			return nil, fmt.Errorf("%s: %w", AgentTaskSigningKeyFile, parseErr)
		}
		return parsed, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect %s: %w", AgentTaskSigningKeyFile, err)
	}
	privateKey, err := GenerateAgentTaskSigningKey()
	if err != nil {
		return nil, err
	}
	if err = writeAtomic(path, privateKey, 0600); err != nil {
		return nil, fmt.Errorf("write %s: %w", AgentTaskSigningKeyFile, err)
	}
	return privateKey, nil
}

func LoadAgentTaskSigningKey(dataDir string) (ed25519.PrivateKey, error) {
	path := filepath.Join(dataDir, AgentTaskSigningKeyFile)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file", AgentTaskSigningKeyFile)
	}
	privateKey, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseAgentTaskSigningPrivateKey(privateKey)
}

func parseAgentTaskSigningPrivateKey(value []byte) (ed25519.PrivateKey, error) {
	if len(value) != ed25519.PrivateKeySize {
		return nil, errors.New("unsupported private key size")
	}
	derived := ed25519.NewKeyFromSeed(value[:ed25519.SeedSize])
	if !bytes.Equal(value, derived) {
		return nil, errors.New("private key contents are inconsistent")
	}
	return ed25519.PrivateKey(value), nil
}

func ValidateAgentTaskSigningKeyFile(dataDir string) error {
	_, err := LoadAgentTaskSigningKey(dataDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func EncodeAgentTaskSigningPublicKey(privateKey ed25519.PrivateKey) (string, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return "", errors.New("invalid Agent task signing private key")
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	return base64.RawURLEncoding.EncodeToString(publicKey), nil
}

func DecodeAgentTaskSigningPublicKey(encoded string) (ed25519.PublicKey, error) {
	publicKey, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode Agent task signing public key: %w", err)
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("Agent task signing public key has an unsupported size")
	}
	return ed25519.PublicKey(publicKey), nil
}

func SignAgentTask(privateKey ed25519.PrivateKey, taskID, agentID, kind string, payload []byte, createdAt time.Time) (string, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return "", errors.New("invalid Agent task signing private key")
	}
	message, err := agentTaskSigningMessage(taskID, agentID, kind, payload, createdAt)
	if err != nil {
		return "", err
	}
	signature := ed25519.Sign(privateKey, message)
	return base64.RawURLEncoding.EncodeToString(signature), nil
}

func VerifyAgentTaskSignature(publicKey ed25519.PublicKey, taskID, agentID, kind string, payload []byte, createdAt time.Time, encodedSignature string) bool {
	if len(publicKey) != ed25519.PublicKeySize {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(encodedSignature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return false
	}
	message, err := agentTaskSigningMessage(taskID, agentID, kind, payload, createdAt)
	if err != nil {
		return false
	}
	return ed25519.Verify(publicKey, message, signature)
}

func agentTaskSigningMessage(taskID, agentID, kind string, payload []byte, createdAt time.Time) ([]byte, error) {
	if taskID == "" || agentID == "" || kind == "" || createdAt.IsZero() {
		return nil, errors.New("Agent task signing fields are incomplete")
	}
	if len(payload) == 0 || !json.Valid(payload) {
		return nil, errors.New("Agent task payload must be valid JSON")
	}
	var canonicalPayload bytes.Buffer
	encoder := json.NewEncoder(&canonicalPayload)
	if err := encoder.Encode(json.RawMessage(payload)); err != nil {
		return nil, fmt.Errorf("canonicalize Agent task payload: %w", err)
	}
	canonicalBytes := bytes.TrimSuffix(canonicalPayload.Bytes(), []byte("\n"))
	envelope := agentTaskSigningEnvelope{
		Version: 1, TaskID: taskID, AgentID: agentID, Kind: kind,
		Payload: base64.RawURLEncoding.EncodeToString(canonicalBytes),
		CreatedAt: createdAt.UTC().Format(time.RFC3339Nano),
	}
	return json.Marshal(envelope)
}
