---
"@zenius-one/secretmanager-go": patch
---

`SecretsEnableTransitEngineSafe` and `SecretsEnableKVEngineSafe` are now safe to call concurrently. When another caller
mounted the engine between the check and the mount, they returned `path is already in use`; they now succeed.
