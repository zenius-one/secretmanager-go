package secretmanager

import (
	"fmt"

	openbao "github.com/openbao/openbao/api/v2"
)

type SecretManagerType string

const (
	SecretMangagerTypeOpenBao SecretManagerType = "openbao" // OpenBao
)

func (smt *SecretManagerType) isValid() bool {
	switch *smt {
	case SecretMangagerTypeOpenBao:
		return true
	default:
		return false
	}
}
func (smt *SecretManagerType) Scan(src any) error {
	switch s := src.(type) {
	case []byte:
		t := SecretManagerType(s)
		if t.isValid() {
			*smt = t
			return nil
		}
		return fmt.Errorf("invalid SecretManagerType: %s", s)
	case string:
		t := SecretManagerType(s)
		if t.isValid() {
			*smt = t
			return nil
		}
		return fmt.Errorf("invalid SecretManagerType: %s", s)
	default:
		return fmt.Errorf("unsupported scan type for SecretManagerType: %T", src)
	}
}

// NewSecretManager initializes and returns an instance of Secret Manager using OpenBao or Vault.
// You can switch to Vault by changing the implementation here without affecting the rest of the codebase, as long as the new implementation adheres to
// the SecretManager interface.
//
// # Takes in an address, token (optional, defaults to "root") and secretManagerType
//
// Examples:
//
// - addr: "http://openbao:8200"
//
// - token: "root"
//
// - secretManagerType: "openbao"
func NewSecretManager(addr, token string, secretManagerType SecretManagerType) (SecretManager, error) {
	var smType = new(SecretManagerType)
	if err := smType.Scan(string(secretManagerType)); err != nil {
		return nil, err
	}
	switch *smType {
	case SecretMangagerTypeOpenBao:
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
			token = "root"
		}
		client.SetToken(token)
		return &OpenBao{client: client}, nil
	default:
		return nil, fmt.Errorf("Unimplemented secret manager. Contact support: developer@zenius.one!")
	}
}
