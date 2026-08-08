/**
 * What the consent sheet needs to know, and what it writes.
 *
 * Assembled in main because it needs the live session (for tool definitions)
 * and the CSP validator. The renderer receives a finished description and sends
 * back a set of selections — it never decides what is safe.
 *
 * Two things this deliberately surfaces that nothing previously showed:
 *
 *   - **Rejected CSP entries.** `validateDeclaredCsp` has always returned them;
 *     no UI displayed them. A server asking for `evil.com;script-src *` should
 *     be visible to the person deciding, not silently dropped.
 *   - **External script capability.** An approved `resourceDomain` can serve
 *     arbitrary script that our hash pinning cannot cover. That is F2's stated
 *     residual, and the sheet has to say so rather than implying the pin covers
 *     everything.
 */
import { validateDeclaredCsp } from './security/cspBuild.js'
import { hashToolDefinition } from './registry/widgetRegistry.js'
import type { CspSourceRejection } from './security/cspDomain.js'
import type { Store } from './store/db.js'
import type { Session } from './mcp/sessionManager.js'

export interface ConsentTool {
  name: string
  description: string
  /**
   * Server-declared title/hint, shown as **copy only**.
   *
   * `readOnlyHint` is untrusted and must never affect what is granted (F3). It
   * is passed through so the sheet can label it as the server's own claim.
   */
  declaredTitle: string | null
  declaredReadOnly: boolean
  /** True when the widget itself can call it; others need user initiation. */
  appVisible: boolean
  schemaHash: string
}

export interface ConsentRequest {
  widgetId: string
  serverId: string
  serverName: string
  toolName: string
  resourceUri: string
  htmlHash: string
  /** True when re-consenting after the server changed something (F9). */
  isReconsent: boolean
  changed: { html: boolean; csp: boolean; tools: string[] }
  tools: ConsentTool[]
  csp: {
    accepted: { connect: string[]; resource: string[]; frame: string[]; baseUri: string[] }
    rejected: Record<string, CspSourceRejection[]>
    /** Any approved resource domain can serve script we cannot pin (F2). */
    allowsExternalScript: boolean
  }
  /** Typed permission set the server asked for (F23). */
  requestedPermissions: string[]
}

export interface ConsentDecision {
  widgetId: string
  tools: string[]
  capabilities: string[]
  permissions: string[]
  /** Approve the CSP domains as validated. Rejected entries are never approved. */
  acceptCsp: boolean
}

export async function buildConsentRequest(
  store: Store,
  session: Session,
  widgetId: string,
): Promise<ConsentRequest | null> {
  const widget = store.getWidget(widgetId)
  if (!widget) return null

  const server = store.getServer(String(widget.server_id))
  const approval = store.getApproval(widgetId)

  const declaredCsp = JSON.parse(String(widget.csp ?? '{}')) as Record<string, unknown>
  const declaredPermissions = JSON.parse(String(widget.permissions ?? '{}')) as Record<string, unknown>
  const validated = validateDeclaredCsp(declaredCsp)

  const { tools } = await session.client.listTools()
  const consentTools: ConsentTool[] = tools
    // The widget's own tool is always relevant; the rest are what it may call.
    .map((tool) => {
      const meta = (tool._meta as { ui?: { visibility?: string[] } } | undefined)?.ui
      const visibility = meta?.visibility ?? ['model', 'app']
      const annotations = tool.annotations as { title?: string; readOnlyHint?: boolean } | undefined
      return {
        name: tool.name,
        description: tool.description ?? '',
        declaredTitle: annotations?.title ?? null,
        declaredReadOnly: annotations?.readOnlyHint === true,
        appVisible: visibility.includes('app'),
        schemaHash: hashToolDefinition(tool),
      }
    })

  // What changed since last time, so re-consent can show a diff rather than an
  // undifferentiated re-prompt — those train people to click through (F9).
  const previousHashes = approval
    ? (JSON.parse(String(approval.approved_tool_schema_hashes ?? '{}')) as Record<string, string>)
    : {}
  const changedTools = consentTools
    .filter((tool) => previousHashes[tool.name] && previousHashes[tool.name] !== tool.schemaHash)
    .map((tool) => tool.name)

  return {
    widgetId,
    serverId: String(widget.server_id),
    serverName: server?.name ?? 'unknown server',
    toolName: String(widget.tool_name),
    resourceUri: String(widget.resource_uri),
    htmlHash: String(widget.html_hash),
    isReconsent: approval !== null,
    changed: {
      html: approval !== null && String(approval.approved_html_hash) !== String(widget.html_hash),
      csp: approval !== null && String(approval.approved_csp) !== JSON.stringify(declaredCsp),
      tools: changedTools,
    },
    tools: consentTools,
    csp: {
      accepted: {
        connect: validated.sources.connect,
        resource: validated.sources.resource,
        frame: validated.sources.frame,
        baseUri: validated.sources.baseUri,
      },
      rejected: validated.rejected,
      allowsExternalScript: validated.sources.resource.length > 0,
    },
    requestedPermissions: Object.keys(declaredPermissions),
  }
}

/**
 * Record a decision.
 *
 * Writes the pin as a tuple — HTML hash, CSP, and the schema of every granted
 * tool — so any of the three changing re-triggers consent (F2, F9). Grants are
 * replaced wholesale rather than merged: a sheet where unticking something left
 * the old grant in place would be worse than no sheet.
 */
export function applyConsent(
  store: Store,
  request: ConsentRequest,
  decision: ConsentDecision,
): void {
  const granted = new Set(decision.tools)
  const schemaHashes = Object.fromEntries(
    request.tools.filter((tool) => granted.has(tool.name)).map((tool) => [tool.name, tool.schemaHash]),
  )

  store.replaceGrants(decision.widgetId, [
    ...decision.tools.map((value) => ({ kind: 'tool', value })),
    ...decision.capabilities.map((value) => ({ kind: 'capability', value })),
    ...decision.permissions.map((value) => ({ kind: 'permission', value })),
  ])

  store.approveWidget({
    widgetId: decision.widgetId,
    approvedHtmlHash: request.htmlHash,
    // Only the validated set is ever approved; rejected entries are shown to
    // the user but never stored.
    approvedCsp: decision.acceptCsp
      ? {
          connectDomains: request.csp.accepted.connect,
          resourceDomains: request.csp.accepted.resource,
          frameDomains: request.csp.accepted.frame,
          baseUriDomains: request.csp.accepted.baseUri,
        }
      : {},
    approvedToolSchemaHashes: schemaHashes,
  })
}
