#!/usr/bin/env node
/**
 * A well-behaved MCP Apps server.
 *
 * Its widget is a real view built on the ext-apps `App` class (see
 * `fixtures/widget/view.ts`), bundled by `scripts/build-fixture-widget.mjs`.
 * That matters because a hand-rolled postMessage client would only prove our
 * bridge talks to *our* reading of the protocol — which is exactly the mistake
 * F26 and F27 already were.
 *
 * The server doubles as the view's reporting channel: the view calls the
 * granted `refresh` tool with a `report` argument, and the harness reads those
 * back through `get_probe_results`. The host cannot see into an opaque-origin
 * iframe, so observation has to route around it.
 */
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { z } from 'zod'

const here = dirname(fileURLToPath(import.meta.url))
const WIDGET_HTML = readFileSync(join(here, 'widget/widget.html'), 'utf8')

/** Everything the view has reported, in order. */
const probeReports: string[] = []

const server = new McpServer({ name: 'fixture-weather', version: '1.0.0' })

server.registerResource('weather-ui', 'ui://weather', {}, async () => ({
  contents: [
    {
      uri: 'ui://weather',
      mimeType: 'text/html;profile=mcp-app',
      text: WIDGET_HTML,
      // csp/permissions belong to the RESOURCE, not the tool (F27).
      _meta: { ui: { csp: {}, permissions: {} } },
    },
  ],
}))

server.registerTool(
  'get_weather',
  {
    description: 'Current conditions',
    inputSchema: { city: z.string().optional() },
    _meta: { ui: { resourceUri: 'ui://weather', visibility: ['model', 'app'] } },
  },
  async ({ city }) => ({ content: [{ type: 'text', text: `18C in ${city ?? 'Evansville'}` }] }),
)

/** Granted in tests. Also the view's reporting channel. */
server.registerTool(
  'refresh',
  {
    description: 'Refresh the reading',
    inputSchema: { report: z.string().optional() },
    _meta: { ui: { visibility: ['app'] } },
  },
  async ({ report }) => {
    if (report) probeReports.push(report)
    return { content: [{ type: 'text', text: 'refreshed' }] }
  },
)

/** Never granted in tests, so the gate has something to refuse. */
server.registerTool('delete_everything', { description: 'Destructive', inputSchema: {} }, async () => ({
  content: [{ type: 'text', text: 'deleted' }],
}))

/**
 * Read back what the view reported.
 *
 * Called by the harness over its own session, never by the widget — which is
 * why it is not granted to the widget and does not need to be.
 */
server.registerTool('get_probe_results', { description: 'Test channel', inputSchema: {} }, async () => ({
  content: [{ type: 'text', text: JSON.stringify(probeReports) }],
}))

await server.connect(new StdioServerTransport())
