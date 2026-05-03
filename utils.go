package secretmanager

import (
	"os"
	"strings"

	openbao "github.com/openbao/openbao/api/v2"
)

const BAO_AUTO_INJECTED_TOKEN_PATH string = "/vault/secrets/token"

func IsTokenError(err error) bool {
	if err == nil {
		return false
	}

	if respErr, ok := err.(*openbao.ResponseError); ok {
		if respErr.StatusCode == 401 || respErr.StatusCode == 403 {
			return true
		}
	}

	return false
}

// Get vault token.
// Environment variable: `BAO_AUTO_INJECTED_TOKEN_PATH` given priority over default.
func GetVaultToken() (string, error) {
	// Read with environment variable: `BAO_AUTO_INJECTED_TOKEN_PATH` given priority over default
	tokenPath := os.Getenv("BAO_AUTO_INJECTED_TOKEN_PATH")
	if tokenPath == "" {
		tokenPath = BAO_AUTO_INJECTED_TOKEN_PATH
	}
	data, err := os.ReadFile(tokenPath)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// Run a callback function with retry. Attempts fetching vault token if there is a token error.
// Checks for IsTokenError, then calls GetVaultToken and then SetTokens if attempt fails.
//
// Defaults:
//
// maxRetries: 0
func WithRetry(maxRetries int, s SecretManager, callback func() error) error {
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

			s.SetToken(token)
			continue
		}

		// Non-token error → fail immediately
		return err
	}

	return lastErr
}
