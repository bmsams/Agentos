/**
 * Widget discovery.
 *
 * Walks a connected server's tools, finds the ones that declare a UI resource,
 * fetches that resource, and records it. Discovery deliberately **never**
 * touches `widget_approvals`: it only ever writes what the server currently
 * declares. Keeping "declared" and "approved" in separate tables is what makes
 * a post-consent swap detectable rather than silently absorbed (F2, F9).
 *
 * Resource-URI extraction and visibility checks come from the ext-apps SDK
 * (`getToolUiResourceUri`, `isToolVisibilityModelOnly`) rather than being
 * reimplemented here — the SDK already handles the legacy `_meta['ui/resourceUri']`
 * spelling alongside the nested `_meta.ui.resourceUri` form.
 */
import { createHash } from 'node:crypto'
import {
  getToolUiResourceUri,
  isToolVisibilityModelOnly,
} from '@modelcontextprotocol/ext-apps/app-bridge'
import type { Tool } from '@modelcontextprotocol/sdk/types.js'
import { hashHtml } from '../protocol/appProtocol.js'
import type { Store } from '../store/db.js'
import type { Session } from '../mcp/sessionManager.js'

export const UI_MIME_TYPE = 'text/html;profile=mcp-app'

/** `_meta.ui` as it appears on a UI *resource* (not on a tool). */
export interface UiResourceMeta {
  csp?: unknown
  permissions?: unknown
  prefersBorder?: unknown
}

interface UiResource {
  html: string
  meta: UiResourceMeta | undefined
}

export interface DiscoveredWidget {
  id: string
  serverId: string
  toolName: string
  resourceUri: string
  htmlHash: string
  /** True when the newly-declared hash differs from what the user approved. */
  changedSinceApproval: boolean
  /** True when there is no approval at all yet. */
  unapproved: boolean
}

export interface DiscoveryReport {
  serverId: string
  widgets: DiscoveredWidget[]
  /** Tools that declared a UI resource we could not fetch or parse. */
  skipped: Array<{ toolName: string; reason: string }>
}

/**
 * Stable id for a widget across rediscovery.
 *
 * Derived from the server and the tool rather than random, so a server
 * republishing does not orphan the user's grants and layout.
 */
function widgetId(serverId: string, toolName: string, resourceUri: string): string {
  return createHash('sha256').update(`${serverId}\n${toolName}\n${resourceUri}`).digest('hex').slice(0, 32)
}

/** sha256 of a tool definition, for detecting a silent schema swap (F9). */
export function hashToolDefinition(tool: Tool): string {
  const canonical = JSON.stringify({
    name: tool.name,
    description: tool.description ?? null,
    inputSchema: tool.inputSchema ?? null,
    outputSchema: (tool as { outputSchema?: unknown }).outputSchema ?? null,
  })
  return createHash('sha256').update(canonical).digest('hex')
}

export class WidgetRegistry {
  readonly #store: Store

  constructor(store: Store) {
    this.#store = store
  }

  async discover(session: Session): Promise<DiscoveryReport> {
    const report: DiscoveryReport = { serverId: session.serverId, widgets: [], skipped: [] }

    const { tools } = await session.client.listTools()

    for (const tool of tools) {
      let resourceUri: string | undefined
      try {
        resourceUri = getToolUiResourceUri(tool)
      } catch (error) {
        // A malformed _meta.ui.resourceUri throws in the SDK helper. One bad
        // tool must not abort discovery for the whole server.
        report.skipped.push({ toolName: tool.name, reason: `invalid resourceUri: ${String(error)}` })
        continue
      }
      if (!resourceUri) continue

      if (isToolVisibilityModelOnly(tool)) {
        // A model-only tool has no business rendering a view in a host with no
        // model. Recording it would offer the user a widget that can never
        // legally call anything.
        report.skipped.push({ toolName: tool.name, reason: 'visibility is model-only' })
        continue
      }

      let resource: UiResource
      try {
        resource = await this.#readUiResource(session, resourceUri)
      } catch (error) {
        report.skipped.push({ toolName: tool.name, reason: `resource read failed: ${String(error)}` })
        continue
      }

      const id = widgetId(session.serverId, tool.name, resourceUri)
      const htmlHash = hashHtml(resource.html)

      this.#store.upsertWidget({
        id,
        serverId: session.serverId,
        toolName: tool.name,
        resourceUri,
        html: Buffer.from(resource.html, 'utf8'),
        htmlHash,
        csp: resource.meta?.csp ?? {},
        permissions: resource.meta?.permissions ?? {},
        prefersBorder: resource.meta?.prefersBorder === true,
      })

      const approval = this.#store.getApproval(id)
      report.widgets.push({
        id,
        serverId: session.serverId,
        toolName: tool.name,
        resourceUri,
        htmlHash,
        unapproved: approval === null,
        changedSinceApproval: approval !== null && String(approval.approved_html_hash) !== htmlHash,
      })
    }

    return report
  }

  /**
   * Read a `ui://` resource, returning its HTML and its UI metadata.
   *
   * The metadata source matters and is easy to get wrong: per spec, `csp`,
   * `permissions` and `prefersBorder` belong to the **resource**, while
   * `resourceUri` and `visibility` belong to the **tool**. Reading the CSP off
   * the tool yields an empty declaration for every well-formed server — the
   * widget then works, so the mistake presents as "no server uses CSP" rather
   * than as a failure.
   *
   * Contents arrive as `text` or base64 `blob`. The MIME type is checked
   * loosely, since servers vary on parameter spelling, but the `ui://` scheme
   * is required because the spec mandates it.
   */
  async #readUiResource(session: Session, resourceUri: string): Promise<UiResource> {
    if (!resourceUri.startsWith('ui://')) throw new Error('not a ui:// resource')

    const result = await session.client.readResource({ uri: resourceUri })
    const contents = result.contents ?? []

    for (const entry of contents) {
      // The SDK types this as a union of text-bearing and blob-bearing shapes,
      // so narrow through a record rather than reaching for both members.
      const record = entry as { mimeType?: unknown; text?: unknown; blob?: unknown; _meta?: unknown }
      const mime = typeof record.mimeType === 'string' ? record.mimeType : ''
      if (mime && !mime.startsWith('text/html')) continue

      // Prefer the content entry's own metadata, falling back to the
      // result-level one — servers place it in both positions in practice.
      const meta =
        (record._meta as { ui?: UiResourceMeta } | undefined)?.ui ??
        (result._meta as { ui?: UiResourceMeta } | undefined)?.ui

      if (typeof record.text === 'string') return { html: record.text, meta }
      if (typeof record.blob === 'string') {
        return { html: Buffer.from(record.blob, 'base64').toString('utf8'), meta }
      }
    }

    throw new Error(`no ${UI_MIME_TYPE} content in ${resourceUri}`)
  }

  /** Snapshot the definitions of a widget's granted tools, for F9. */
  async snapshotToolSchemas(session: Session, toolNames: readonly string[]): Promise<Record<string, string>> {
    const { tools } = await session.client.listTools()
    const wanted = new Set(toolNames)
    const snapshot: Record<string, string> = {}
    for (const tool of tools) {
      if (wanted.has(tool.name)) snapshot[tool.name] = hashToolDefinition(tool)
    }
    return snapshot
  }
}
