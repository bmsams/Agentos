/**
 * Production `SecretVault` over Electron's `safeStorage` (F8).
 *
 * Kept in its own module so `vault.ts` stays free of Electron imports — the
 * F7 tamper tests exercise that file directly under plain Node, and they could
 * not if importing it pulled in `electron`.
 *
 * ## What happens with no OS keychain
 *
 * `safeStorage.isEncryptionAvailable()` is false on Linux boxes without a
 * keyring, in many containers, and on CI. The tempting move is a plaintext
 * fallback behind a flag. We do not do that:
 *
 *   - A plaintext key file makes F7's HMAC forgeable by anything that can read
 *     the user's home directory, which is the exact adversary F7 exists for,
 *     and it makes the result-cache encryption in F4 decorative.
 *   - A flag that weakens a control is the pattern this codebase keeps arguing
 *     against. F11's whole point was that a control you can skip is not a
 *     control.
 *
 * Instead this constructor throws, and the caller degrades the *feature*:
 * the app boots, the shell and audit viewer work, and `SessionManager` refuses
 * every connection with a message explaining why. Failing the feature keeps the
 * control intact; failing the control to keep the feature is how this goes
 * wrong.
 */
import { randomBytes } from 'node:crypto'
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { KEY_BYTES, type SecretVault } from './vault.js'

/** The slice of Electron's `safeStorage` we depend on. */
export interface SafeStorageLike {
  isEncryptionAvailable(): boolean
  encryptString(plainText: string): Buffer
  decryptString(encrypted: Buffer): string
}

export class KeychainUnavailableError extends Error {
  constructor() {
    super(
      'No OS keychain is available, so secrets cannot be stored safely. ' +
        'Servers will not be started. On Linux this usually means no keyring ' +
        'daemon (gnome-keyring or kwallet) is running for this session.',
    )
    this.name = 'KeychainUnavailableError'
  }
}

interface VaultFile {
  version: 1
  /** name → base64 key material. The whole file is encrypted before writing. */
  keys: Record<string, string>
}

export class ElectronSecretVault implements SecretVault {
  readonly #safeStorage: SafeStorageLike
  readonly #path: string
  #cache: Map<string, Buffer> | null = null

  constructor(safeStorage: SafeStorageLike, vaultPath: string) {
    if (!safeStorage.isEncryptionAvailable()) throw new KeychainUnavailableError()
    this.#safeStorage = safeStorage
    this.#path = vaultPath
  }

  getOrCreateKey(name: string): Buffer {
    const keys = this.#load()

    const existing = keys.get(name)
    if (existing) return existing

    const created = randomBytes(KEY_BYTES)
    keys.set(name, created)
    this.#persist(keys)
    return created
  }

  #load(): Map<string, Buffer> {
    if (this.#cache) return this.#cache

    const keys = new Map<string, Buffer>()
    if (existsSync(this.#path)) {
      // A vault we cannot decrypt is not the same as an empty one. Silently
      // starting over would mint fresh keys and invalidate every stored HMAC,
      // presenting as mass tampering — so surface it instead of guessing.
      const decrypted = this.#safeStorage.decryptString(readFileSync(this.#path))
      const parsed = JSON.parse(decrypted) as VaultFile
      for (const [name, encoded] of Object.entries(parsed.keys)) {
        keys.set(name, Buffer.from(encoded, 'base64'))
      }
    }

    this.#cache = keys
    return keys
  }

  #persist(keys: Map<string, Buffer>): void {
    const file: VaultFile = {
      version: 1,
      keys: Object.fromEntries([...keys].map(([name, key]) => [name, key.toString('base64')])),
    }
    mkdirSync(dirname(this.#path), { recursive: true })
    // 0600: the encryption is the real control, but there is no reason to let
    // other local users read even the ciphertext.
    writeFileSync(this.#path, this.#safeStorage.encryptString(JSON.stringify(file)), { mode: 0o600 })
  }
}

/**
 * Build the production vault, or explain why there is not one.
 *
 * Returns a discriminated result rather than throwing, because "no keychain" is
 * a state the UI has to render, not an exception to crash on.
 */
export function createVault(
  safeStorage: SafeStorageLike,
  userDataPath: string,
): { ok: true; vault: SecretVault } | { ok: false; reason: string } {
  try {
    return { ok: true, vault: new ElectronSecretVault(safeStorage, join(userDataPath, 'vault.bin')) }
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : String(error) }
  }
}
