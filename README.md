# About

**secretmanager-go** provides an unified abstracted interface for interacting with secret managers like OpenBao, Vault.
The goal of this project is not to replace the existing vendor APIs. Attempt is to provide a simplified interface for quick everyday use through an unified interface.

**Baked in features include**:

- Easy to use interface.
- Can add more Secret Managers by leveraging interface.

- For OpenBao:
  - Configurable Retry attempts that refresh periodic token.
  - Ready-to-work with OpenBao Agent Injector for CloudNative applications.
  - Idempotent operations

---

## Usage

**Initializea OpenBao SecretManager using the `NewSecretManager` constructor**:

```go
import (
    "fmt"

    sm "github.com/zenius-one/secretmanager-go"
)

type App {
    SM sm.SecretManager
}

// Initialize SecretsManager
func (app *App) initSecretManager() {
    var err error

    // For demonstration only. Set this via kubernetes secrets or manifest.
    os.SetEnv("BAO_AUTO_INJECTED_TOKEN_PATH", "/vault/secrets/token")

    // If no token is supplied, secretManager does the following:
    // (1) First, attempts to use `GetVaultToken()`.
    //      - Attempts to get the token from its path, set via Environment variable: `BAO_AUTO_INJECTED_TOKEN_PATH`.
    //      - If no path found, the path defaults to "/vault/secrets/token".
    // (2) If still no token found, defaults to "root". This would be same as if OpenBao is set for development.
	app.SM, err = sm.NewSecretManager("http://openbao.openbao.svc.cluster.local:8200", "", sm.SecretMangagerTypeOpenBao)
	if err != nil {
		fmt.Errorf(err)
	}
}
```

**Usage**

```go
import (
    "fmt"
    "os"

    sm "github.com/zenius-one/secretmanager-go"
)

const (
    TRANSIT_ENGINE_PATH = "/path/to/transit"
    HMAC_KEY = "hmac"
)

func main() {
    app := new(App)
    app.initSecretManager()

    // (1) Create a Transit Secrets Engine. (Note: Engines usually have to be created only once, so run as a bootstrap op)
    // The transit Engine is used as an encryption-as-a-service and a no-in-app-secret-retention ploy to do hashing, encrypt/decrypt operations.
    err := app.SM.SecretsEnableTransitEngineSafe(TRANSIT_ENGINE_PATH)
    if err != nil {
        fmt.Errorf("failed to enable transit engine at path: %s\n", TRANSIT_ENGINE_PATH)
    }

    // Create a cryptographic Key using the secret Engine. Keys are used to generate hashes or encrypt, decrypt.
    // The following creates a HMAC Key for hashing.
    // Do note that the hmac key must exist on a transit engine path.

    keyPath := fmt.Sprintf("%s/keys/%s", TRANSIT_ENGINE_PATH, HMAC_KEY)
    err := app.SM.CreateKeyIfNotExistsSafe(keyPath, sm.KeyTypeHMAC)
    if err != nil {
        fmt.Errorf("failed to generate HMAC key at path: %s\n", keyPath)
    }


    // Usually you want to do a hash on some sensitive data.

    // Dummy Data
    type PII {
        Identifier string
        Value string
        Validated bool
    }
    user := []PII{
        { Identifier: "Name", Value: "Jayanta Samaddar", Validated: true },
        { Identifier: "Email", Value: "email@johndoe.com", Validated: false }
    }
    // Serialized
    b, _ := json.Marshal(&user)

    // Generate a HMAC
    hmac, err := HMAC(TRANSIT_ENGINE_PATH, HMAC_KEY, b)
    if err != nil {
        fmt.Errorf("failed to generate HMAC hash. (MountPath: %s, Key: %s", TRANSIT_ENGINE_PATH, HMAC_KEY)
    }
}
```

You can also use a vendor specific SecretManager exposed as:

- **OpenBao**: `NewOpenBaoSecretManager`

---

---

## Releasing

Releases are driven by [Changesets](https://github.com/changesets/changesets). Do not tag by hand.

1. In your pull request, run `pnpm install` once, then `pnpm changeset`, and commit the file it writes.
2. Merging to `main` makes `.github/workflows/release.yml` bump the version in `package.json`, write `CHANGELOG.md`, tag
   `vX.Y.Z` and create the GitHub Release.

If a release stops half way, run the Release workflow by hand.
