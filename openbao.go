package secretmanager

import (
	"context"
	"encoding/base64"
	"fmt"
	"maps"

	openbao "github.com/openbao/openbao/api/v2"
)

// OpenBao is an implementation of SecretManager interface using OpenBao as the underlying secrets management solution.
// This allows us to manage encryption keys and perform encryption/decryption operations using OpenBao's transit secrets engine.
//
// Transit Engine Usage: https://openbao.org/docs/secrets/transit/#usage
type OpenBao struct {
	client *openbao.Client
}

// Constructor to create OpenBaoSecretManager
func NewOpenBaoSecretManager(addr, token string) (SecretManager, error) {
	config := openbao.DefaultConfig()
	client, err := openbao.NewClient(config)
	if err != nil {
		return nil, err
	}
	// Set address
	if err = client.SetAddress(addr); err != nil {
		return nil, err
	}
	// Set token
	if token == "" {
		t, err := GetVaultToken()
		if err != nil {
			token = "root"
		}
		token = t
	}
	client.SetToken(token)
	return &OpenBao{client: client}, nil
}

// Sets Token
func (c *OpenBao) SetToken(v string) {
	c.client.SetToken(v)
}

// Run a callback function with retry. Attempts fetching vault token if there is a token error.
func (c *OpenBao) WithRetry(maxRetries int, callback func() error) error {
	if maxRetries < 0 {
		maxRetries = 0
	}

	var lastErr error

	for i := 0; i <= maxRetries; i++ {
		err := callback()
		if err == nil {
			return nil
		}

		lastErr = err

		if IsTokenError(err) {
			// Reload token from injected file
			token, tErr := GetVaultToken()
			if tErr != nil {
				return tErr
			}

			c.client.SetToken(token)
			continue
		}

		// Non-token error → fail immediately
		return err
	}

	return lastErr
}

// SecretsEnableTransitEngineSafe enables the transit secrets engine at the specified path if it's not already enabled.
// This is idempotent and safe to call concurrently.
func (c *OpenBao) SecretsEnableTransitEngineSafe(path string) error {
	return c.enableEngineSafe(path, &openbao.MountInput{
		Type:        "transit",
		Description: "Restricted access global transit secrets store for NextHIS",
	})
}

// SecretsEnableKVEngineSafe enables the KV-v2 secrets engine at the specified path if it's not already enabled.
// This is idempotent and safe to call concurrently.
func (c *OpenBao) SecretsEnableKVEngineSafe(path string) error {
	return c.enableEngineSafe(path, &openbao.MountInput{
		Type:        "kv",
		Description: "Restricted access global key-value secrets store for NextHIS",
		Options: map[string]string{
			"version": "2", // KV Version 2. Use "1" for KV Version 1
		},
	})
}

// enableEngineSafe mounts a secrets engine unless one is already mounted at path. Another caller can mount it between
// the check and the mount, which OpenBao refuses with "path is already in use". So after a failed mount, look again: an
// engine of the wanted type being there is success.
func (c *OpenBao) enableEngineSafe(path string, input *openbao.MountInput) error {
	return c.WithRetry(1, func() error {
		mounts, err := c.client.Sys().ListMounts()
		if err != nil {
			return err
		}
		// Already exists? Return no error. Maintains idempotency.
		if _, ok := mounts[path+"/"]; ok {
			return nil
		}

		mountErr := c.client.Sys().Mount(path, input)
		if mountErr == nil {
			return nil
		}
		mounts, err = c.client.Sys().ListMounts()
		if err != nil {
			return mountErr
		}
		if mount, ok := mounts[path+"/"]; ok && mount.Type == input.Type {
			return nil
		}
		return mountErr
	})
}

// CreateKeySafe creates a key in OpenBao if it doesn't exist already. This is idempotent and can be called multiple times without side effects
//
// Example: For creating a key for encrypting PII data for a specific organization:
//
// - secretPath: fmt.Sprintf("regions/%s/transit/keys/person_pii", regionID)`
// - keyType: "aes256-gcm96"
func (c *OpenBao) CreateKeyIfNotExistsSafe(secretPath string, keyType KeyType, params map[string]any) error {
	return c.WithRetry(1, func() error {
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

		keyMap := map[string]any{
			"type": keyType,
		}
		switch keyType {
		case KeyTypeHMAC:
			keyMap["key_size"] = 32 // 256-bit HMAC
		default:
		}
		maps.Copy(keyMap, params)

		// Create
		_, err = c.client.Logical().Write(secretPath, keyMap)
		return err
	})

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
	return c.WithRetry(1, func() error {
		// Upsert
		_, err := c.client.KVv2(mountPath).Put(ctx, secretPath, data)
		if err != nil {
			return err
		}
		return nil
	})
}

// GetKVSecret fetches a KV Secret from given mountPath and secretPath.
//
// Where,
//
// - `mountPath`: the path to the secrets engine.
//
// - `secretPath`: the path relative to the `mountPath` where the data is to be stored
func (c *OpenBao) GetKVSecret(ctx context.Context, mountPath, secretPath string) (map[string]any, error) {
	var (
		secret *openbao.KVSecret
		err    error
	)
	err = c.WithRetry(1, func() error {
		secret, err = c.client.KVv2(mountPath).Get(ctx, secretPath)
		if err != nil {
			return err
		}
		return nil
	})
	return secret.Data, err
}

// HMAC generates an HMAC for the given data using a predefined key in OpenBao
func (c *OpenBao) HMAC(enginePath, keyName string, data []byte) (string, error) {
	var (
		hmac string
		err  error
		ok   bool
	)
	err = c.WithRetry(1, func() error {
		path := fmt.Sprintf("%s/hmac/%s", enginePath, keyName)

		resp, err := c.client.Logical().Write(path, map[string]any{
			"input": base64.StdEncoding.EncodeToString(data),
		})
		if err != nil {
			return err
		}

		hmac, ok = resp.Data["hmac"].(string)
		if !ok {
			return fmt.Errorf("hmac missing")
		}
		return nil
	})

	return hmac, err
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

	var (
		cipher string
		err    error
		ok     bool
	)

	err = c.WithRetry(1, func() error {
		resp, err := c.client.Logical().Write(path, map[string]interface{}{
			"plaintext": input,
		})
		if err != nil {
			return err
		}

		cipher, ok = resp.Data["ciphertext"].(string)
		if !ok {
			return fmt.Errorf("ciphertext missing in response")
		}
		return nil
	})
	return cipher, err

}

// Decrypt decrypts the given cipher using OpenBao's transit engine
func (c *OpenBao) Decrypt(enginePath, keyName string, cipherText string) ([]byte, error) {
	// path := fmt.Sprintf("nexthis/tenants/transit/decrypt/tenant_%s_pii", organizationID)
	path := fmt.Sprintf("%s/decrypt/%s", enginePath, keyName)

	var (
		decoded []byte
		err     error
	)
	err = c.WithRetry(1, func() error {
		resp, err := c.client.Logical().Write(path, map[string]interface{}{
			"ciphertext": cipherText,
		})
		if err != nil {
			return err
		}

		plaintextB64, ok := resp.Data["plaintext"].(string)
		if !ok {
			return fmt.Errorf("plaintext missing in response")
		}

		decoded, err = base64.StdEncoding.DecodeString(plaintextB64)
		return err
	})

	return decoded, err
}
