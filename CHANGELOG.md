# Changelog — K9o.Kibo (.NET)

## 1.6.0

### Breaking (project id)

- `EncryptInput` and `DecryptInput` have a new required value, `projectId`, directly after `providerConfig`: the id of the project the client uses. It is bound into the envelope, so an envelope sealed for one project does not open for another. `Kibo.Encrypt` and `Kibo.Decrypt` refuse an empty one with `K9O_INVALID_FIELD_VALUE` before the core is called.
- Envelopes made by `Kibo.Encrypt` in earlier versions do not open with this version. Open them with the earlier version and seal them again. Ciphertexts of `KiboClientCore` still open.
- The credential of `EncryptInput`, `DecryptInput` and the generated `AppSealInput` and `AppOpenInput` (namespace `uniffi.kibo_kms_rest_ffi`) is `kmsCredential` (before: `kmsCred`). The records of `K9o.Kibo.ClientCore` have `KmsCredential` (before: `KmsCred`).
- `Kibo.Encrypt` and `Kibo.Decrypt` refuse a Kibo core that does not declare that it binds the project id (`K9O_CRYPTO_PROJECT_BINDING_UNSUPPORTED`), before the core is called. They need `zk-bundle-v2.18.0` or later.
- The core refuses an `encryptionContext` key that starts with `kibo:` with `K9O_INVALID_FIELD_VALUE`.

### Changed

- Binds Kibo core 2.18.1. A KMS or Vault redirect is refused with `K9O_REDIRECT_REFUSED`. New optional `FfiProviderConfig.VaultRedirectAllowOrigins` (needs a native library from 2.17.0 or later) (Vault only, unset by default) lists the node origins a redirect may be followed to.
- `KiboClientCore` refuses a plain-http Vault address (`ProviderConfig.VaultAddress`, `FfiFederationSpec.Vault.VaultAddr`) or key URL off loopback with `K9O_INVALID_BASE_URL`. There is no opt-in: `K9O_ALLOW_INSECURE_HTTP` is ignored here.

### Fixed

- The public source repository builds on its own: it uses the `K9o.Core` package when the core SDK's source is not beside it.

### Linux systems

- On Linux, this package needs glibc 2.34 or newer on x86-64 (Red Hat Enterprise Linux 9, Ubuntu 22.04, Debian 12) and glibc 2.28 or newer on arm64 (Red Hat Enterprise Linux 8, Ubuntu 20.04, Debian 11). Alpine and other systems without glibc are not supported.

## 1.5.2

### Changed

- README: Architecture at a glance, illustrations, and the package table lists only the packages for that SDK.

## 1.5.0

### Added

- `K9o.Kibo.ClientCore.KiboClientCore`: the client core for `client.Crypto` on a BYOK or HYOK project. Register it with `client.Crypto.UseClientCore(core)`. It fetches the federated token, exchanges it with your cloud (`acquire_kms_credential`, with a deadline, 30 s by default, `KIBO_EXCHANGE_TIMEOUT` on expiry), then seals or opens with your own KMS. Needs `zk-bundle-v2.16.3` or later.
- `K9o.Kibo.ClientCore.FfiAppCore`: the core to pass as `KiboClientCoreConfig.Core`. It converts your data to and from the generated binding and calls the native library; errors become `KError` (`UPSTREAM_KMS_ERROR` when your own KMS refuses). The native library is found under `runtimes/<rid>/native/` or next to the executable, and is loaded on the first call.
- A key pin is required: it refuses to be built without a non-empty `ExpectedKeyRefs`, refuses a core that does not list `expected_key_refs` (`K9O_CRYPTO_KEY_PIN_UNENFORCED`), and never takes the key, provider or project from the platform's answer. A response naming another provider or project is refused (`K9O_INVALID_FIELD_VALUE`). The exchanged credential is reused until 60 s before it expires; the token is fetched on every call.

### Changed

- The generated binding is the one of `zk-bundle-v2.16.4`. `EncryptInput` and `DecryptInput` take a trailing `ExpectedKeyRefs` list.
- A call whose own `ExpectedKeyRefs` does not contain the configured key is refused per item with `K9O_CRYPTO_UNEXPECTED_KEY` before the federated token is fetched and before the cloud exchange (it was only refused later, inside seal/open).
- README description.
