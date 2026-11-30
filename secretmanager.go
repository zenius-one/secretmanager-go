package secretmanager

import (
	"context"
	"fmt"
)

type KeyType string

const (
	KeyTypeAES128GCM96     KeyType = "aes128-gcm96"      // AES 128 GCM with 96-bit tag. This is the default key type if not specified otherwise.
	KeyTypeAES256GCM96     KeyType = "aes256-gcm96"      // AES 256 GCM with 96-bit tag. This is a stronger key type and can be used for highly sensitive data, but it may have slightly higher latency compared to AES 128 GCM.
	KeyTypeChaCha20Poly130 KeyType = "chacha20-poly1305" // ChaCha20-Poly1305 AEAD cipher. This is a good alternative to AES-GCM and can be used for encrypting data with high performance requirements, especially on platforms that do not have hardware acceleration for AES.
	KeyTypeEd25519         KeyType = "ed25519"           // Ed25519 signature algorithm. This is used for generating HMACs for data integrity verification, but it cannot be used for encryption/decryption.
	KeyTypeECDSAP256       KeyType = "ecdsa-p256"        // ECDSA with P-256 curve. This is another option for generating HMACs, but it is generally less efficient than Ed25519 and is not recommended for new applications.
	KeyTypeECDSAP384       KeyType = "ecdsa-p384"        // ECDSA with P-384 curve. This is a stronger option for generating HMACs, but it is generally less efficient than Ed25519 and is not recommended for new applications.
	KeyTypeECDSAP521       KeyType = "ecdsa-p521"        // ECDSA with P-521 curve. This is the strongest option for generating HMACs, but it is generally less efficient than Ed25519 and is not recommended for new applications.
	KeyTypeRSA2048         KeyType = "rsa-2048"          // RSA with 2048-bit key. This is a widely used option for generating HMACs, but it is generally less efficient than Ed25519 and is not recommended for new applications.
	KeyTypeRSA4096         KeyType = "rsa-4096"          // RSA with 4096-bit key. This is a stronger option for generating HMACs, but it is generally less efficient than Ed25519 and is not recommended for new applications.
	KeyTypeHMAC            KeyType = "hmac"              // The HMAC key type only supports HMAC, and behaves identically to other algorithms with respect to the HMAC operations but supports key import (BYOK). By default, the HMAC key type uses a 256-bit key.
)

func (kt *KeyType) isValid() bool {
	switch *kt {
	case KeyTypeAES128GCM96, KeyTypeAES256GCM96, KeyTypeChaCha20Poly130, KeyTypeEd25519, KeyTypeECDSAP256, KeyTypeECDSAP384, KeyTypeECDSAP521, KeyTypeRSA2048, KeyTypeRSA4096, KeyTypeHMAC:
		return true
	default:
		return false
	}
}

func (kt *KeyType) Scan(src any) error {
	switch s := src.(type) {
	case []byte:
		t := KeyType(s)
		if t.isValid() {
			*kt = t
			return nil
		}
		return fmt.Errorf("invalid KeyType: %s", s)
	case string:
		t := KeyType(s)
		if t.isValid() {
			*kt = t
			return nil
		}
		return fmt.Errorf("invalid KeyType: %s", s)
	default:
		return fmt.Errorf("unsupported scan type for KeyType: %T", src)
	}
}

/* SecretManager enables operations on a Secret Manager like OpenBao, Vault etc. */
type SecretManager interface {
	HMAC(enginePath, keyName string, data []byte) (string, error)                                // Generate a HMAC using a predefined key in OpenBao.
	Encrypt(enginePath, keyName string, data []byte) (string, error)                             // Encrypt data using OpenBao's transit engine.
	Decrypt(enginePath, keyName string, cipherText string) ([]byte, error)                       // Decrypt the given cipher using OpenBao's transit engine.
	SecretsEnableTransitEngineSafe(path string) error                                            // Enables the transit secrets engine. Idempotent operation.
	SecretsEnableKVEngineSafe(path string) error                                                 // Enables the KV-v2 secrets engine. Idempotent operation.
	CreateKeyIfNotExistsSafe(secretPath string, keyType KeyType, args map[string]any) error      // Create a Key. Idempotent operation.
	UpsertKVSecret(ctx context.Context, mountPath, secretPath string, data map[string]any) error // Update a KVv2 Secret (new version).
	GetKVSecret(ctx context.Context, mountPath, secretPath string) (map[string]any, error)       // Get a KV Secret.
	SetToken(v string)                                                                           // Set a token.
	WithRetry(maxRetries int, callback func() error) error                                       // Function to Retry a callback with the client.
}

type KeyPurpose string

const (
	KeyPurposePII  KeyPurpose = "pii"  // Personally Identifiable Information
	KeyPurposeHMAC KeyPurpose = "hmac" // HMAC generation for data integrity verification
)

func (kp *KeyPurpose) Scan(src any) error {
	switch s := src.(type) {
	case []byte:
		*kp = KeyPurpose(s)
	case string:
		*kp = KeyPurpose(s)
	default:
		return fmt.Errorf("unsupported scan type for KeyPurpose: %T", src)
	}
	return nil
}

type KeyRef struct {
	Scope          string     `json:"scope"`
	OrganizationID string     `json:"organization_id"`
	Purpose        KeyPurpose `json:"purpose"`
}
