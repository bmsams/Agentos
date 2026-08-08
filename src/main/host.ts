/**
 * Host assembly — everything main owns, wired together in one place.
 *
 * Kept out of `index.ts` so the composition is testable without Electron's app
 * lifecycle: `createHost` takes its Electron dependencies as parameters, so a
 * test can pass a fake `safeStorage` and a temp directory.
 *
 * The ordering rule that matters: if there is no vault, there are no sessions.
 * A host that cannot store secrets safely refuses to start servers rather than
 * starting them with weaker guarantees (see `electronVault.ts`).
 */
import { join } from 'node:path'
import { Store } from './store/db.js'
import { SessionManager } from './mcp/sessionManager.js'
import { WidgetRegistry } from './registry/widgetRegistry.js'
import { MountRegistry } from './bridge/mounts.js'
import { BridgeRouter, type HostActions } from './bridge/router.js'
import { ResultCache } from './resultCache.js'
import { TelemetryRegistry } from './telemetry.js'
import { createVault, type SafeStorageLike } from './security/electronVault.js'
import { InMemorySecretVault, type SecretVault } from './security/vault.js'

export interface Host {
  store: Store
  sessions: SessionManager
  registry: WidgetRegistry
  mounts: MountRegistry
  router: BridgeRouter
  results: ResultCache
  telemetry: TelemetryRegistry
  actions: HostActions
  /**
   * Null when no OS keychain is available. Nothing that persists a secret runs
   * in that state, and the UI is expected to say so.
   */
  vaultUnavailableReason: string | null
}

export interface CreateHostOptions {
  userDataPath: string
  safeStorage: SafeStorageLike
  actions: HostActions
  /**
   * Test-only escape from the keychain requirement.
   *
   * Not a production bypass: this parameter has no wiring to a flag, an env
   * var, or a config file, so the only way to reach it is to call `createHost`
   * from a test. Production goes through `index.ts`, which never passes it.
   */
  vaultOverride?: SecretVault
}

export function createHost(options: CreateHostOptions): Host {
  let vault: SecretVault | null = options.vaultOverride ?? null
  let vaultUnavailableReason: string | null = null

  if (!vault) {
    const result = createVault(options.safeStorage, options.userDataPath)
    if (result.ok) {
      vault = result.vault
    } else {
      vaultUnavailableReason = result.reason
    }
  }

  // The store still opens without a vault so the audit viewer and server list
  // render — but with an ephemeral key, so every existing spec reads as
  // tampered and SessionManager refuses it. Failing the feature, not the
  // control.
  const store = new Store(join(options.userDataPath, 'agentos.db'), vault ?? new InMemorySecretVault())

  const sessions = new SessionManager(store)
  const registry = new WidgetRegistry(store)
  const mounts = new MountRegistry()
  const results = new ResultCache()
  const telemetry = new TelemetryRegistry()
  const router = new BridgeRouter(mounts, sessions, store, options.actions, undefined, results, telemetry)

  // A session that dies must not leave mounts able to name it.
  const originalDisconnect = sessions.disconnect.bind(sessions)
  sessions.disconnect = async (serverId: string): Promise<void> => {
    mounts.unmountServer(serverId)
    await originalDisconnect(serverId)
  }

  return { store, sessions, registry, mounts, router, results, telemetry, actions: options.actions, vaultUnavailableReason }
}
