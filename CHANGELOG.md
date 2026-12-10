# @zenius-one/secretmanager-go

## 0.2.2

### Patch Changes

- [#1](https://github.com/zenius-one/secretmanager-go/pull/1) [`3c01215`](https://github.com/zenius-one/secretmanager-go/commit/3c01215e6b63246a0da3a579163ecf843572d1cc) Thanks [@jayantasamaddar](https://github.com/jayantasamaddar)! - `SecretsEnableTransitEngineSafe` and `SecretsEnableKVEngineSafe` are now safe to call concurrently. When another caller
  mounted the engine between the check and the mount, they returned `path is already in use`; they now succeed.
