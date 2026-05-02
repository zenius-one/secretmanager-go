package secretmanager

import (
	"context"
	"encoding/base64"
	"fmt"

	openbao "github.com/openbao/openbao/api/v2"
)

// OpenBao is an implementation of SecretManager interface using OpenBao as the underlying secrets management solution.
// This allows us to manage encryption keys and perform encryption/decryption operations using OpenBao's transit secrets engine.
//
// Transit Engine Usage: https://openbao.org/docs/secrets/transit/#usage
type OpenBao struct {
	client *openbao.Client
}

// SecretsEnableTransitEngineSafe enables the transit secrets engine at the specified path if it's not already enabled.
// This is idempotent and can be called multiple times without side effects.
func (c *OpenBao) SecretsEnableTransitEngineSafe(path string) error {
	mounts, err := c.client.Sys().ListMounts()
	if err != nil {
		return err
	}

	// Already exists? Return no error. Maintains idempotency.
	if _, ok := mounts[path+"/"]; ok {
		return nil
	}

	return c.client.Sys().Mount(path, &openbao.MountInput{
		Type:        "transit",
		Description: "Restricted access global transit secrets store for NextHIS",
	})
}

// SecretsEnableTransitEngineSafe enables the KV-v2 secrets engine at the specified path if it's not already enabled.
// This is idempotent and can be called multiple times without side effects.
func (c *OpenBao) SecretsEnableKVEngineSafe(path string) error {
	mounts, err := c.client.Sys().ListMounts()
	if err != nil {
		return err
	}

	// Already exists? Return no error. Maintains idempotency.
	if _, ok := mounts[path+"/"]; ok {
		return nil
	}

	return c.client.Sys().Mount(path, &openbao.MountInput{
		Type:        "kv",
		Description: "Restricted access global key-value secrets store for NextHIS",
		Options: map[string]string{
			"version": "2", // KV Version 2. Use "1" for KV Version 1
		},
	})
}

// CreateKeySafe creates a key in OpenBao if it doesn't exist already. This is idempotent and can be called multiple times without side effects
//
// Example: For creating a key for encrypting PII data for a specific organization:
//
// - secretPath: fmt.Sprintf("regions/%s/transit/person_pii", regionID)`
// - keyType: "aes256-gcm96"
func (c *OpenBao) CreateKeyIfNotExistsSafe(secretPath string, keyType KeyType) error {
	// Check if KeyType is valid
	if !keyType.isValid() {
		return fmt.Errorf("invalid key type: %s", keyType)
	}

	// Check if exists
	secret, err := c.client.Logical().Read(secretPath)
	if err != nil {
		return err
	}

	// Secret already exists? Return no error. Maintains idempotency.
	if secret != nil {
		return nil
	}

	// Create
	_, err = c.client.Logical().Write(secretPath, map[string]any{
		"type": keyType,
	})
	return err
}

// UpdateKVSecret creates or updates a secret using a mountPath and secretPath. If the path exists, a new version is created.
// OpenBao maintains KVv2 secret versions.
//
// Where,
//
// - `mountPath`: the path to the secrets engine.
//
// - `secretPath`: the path relative to the `mountPath` where the data is to be stored
func (c *OpenBao) UpsertKVSecret(ctx context.Context, mountPath, secretPath string, data map[string]any) error {
	// Upsert
	_, err := c.client.KVv2(mountPath).Put(ctx, secretPath, data)
	if err != nil {
		return err
	}
	return nil
}

// GetKVSecret fetches a KV Secret from given mountPath and secretPath.
//
// Where,
//
// - `mountPath`: the path to the secrets engine.
//
// - `secretPath`: the path relative to the `mountPath` where the data is to be stored
func (c *OpenBao) GetKVSecret(ctx context.Context, mountPath, secretPath string) (map[string]any, error) {
	// Upsert
	secret, err := c.client.KVv2(mountPath).Get(ctx, secretPath)
	if err != nil {
		return nil, err
	}
	return secret.Data, nil
}

// HMAC generates an HMAC for the given data using a predefined key in OpenBao
func (c *OpenBao) HMAC(enginePath, keyName string, data []byte) (string, error) {
	path := fmt.Sprintf("%s/hmac/%s", enginePath, keyName)

	resp, err := c.client.Logical().Write(path, map[string]any{
		"input": base64.StdEncoding.EncodeToString(data),
	})
	if err != nil {
		return "", err
	}

	hmac, ok := resp.Data["hmac"].(string)
	if !ok {
		return "", fmt.Errorf("hmac missing")
	}

	return hmac, nil
}

// All plaintext data must be base64-encoded.
// This is because the transit engine expects the plaintext to be a string, and base64 encoding allows us to represent arbitrary binary data as a string safely.
// OpenBao will handle the base64 decoding internally before encryption, so we just need to ensure that we encode our plaintext data correctly before sending it to OpenBao.
// Failure to do this will result in errors or incorrect encryption results.
// By encoding the data in base64, we can ensure that it is transmitted correctly and securely to OpenBao for encryption.
// The same applies to decryption, where the ciphertext returned by OpenBao will also be base64-encoded and needs to be decoded back into bytes after decryption.

// Encrypt encrypts the given data using OpenBao's transit engine
func (c *OpenBao) Encrypt(enginePath, keyName string, data []byte) (string, error) {
	path := fmt.Sprintf("%s/encrypt/%s", enginePath, keyName)

	input := base64.StdEncoding.EncodeToString(data)

	resp, err := c.client.Logical().Write(path, map[string]interface{}{
		"plaintext": input,
	})
	if err != nil {
		return "", err
	}

	cipher, ok := resp.Data["ciphertext"].(string)
	if !ok {
		return "", fmt.Errorf("ciphertext missing in response")
	}
	return cipher, nil
}

// Decrypt decrypts the given cipher using OpenBao's transit engine
func (c *OpenBao) Decrypt(enginePath, keyName string, cipherText string) ([]byte, error) {
	// path := fmt.Sprintf("nexthis/tenants/transit/decrypt/tenant_%s_pii", organizationID)
	path := fmt.Sprintf("%s/decrypt/%s", enginePath, keyName)

	resp, err := c.client.Logical().Write(path, map[string]interface{}{
		"ciphertext": cipherText,
	})
	if err != nil {
		return nil, err
	}

	plaintextB64, ok := resp.Data["plaintext"].(string)
	if !ok {
		return nil, fmt.Errorf("plaintext missing in response")
	}

	return base64.StdEncoding.DecodeString(plaintextB64)
}
