#!/usr/bin/env node
/**
 * A server exposing one widget per init pattern, for the F5 corpus.
 *
 * Each tool returns the same trivial result; the difference is entirely in how
 * its view initializes. That isolates the variable F5 is actually about — when
 * a view registers its tool-result handler — from everything else.
 */
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))

const PATTERNS = [
  'handler-before-connect',
  'handler-after-connect',
  'render-on-connect',
  'never-reads-result',
] as const

const server = new McpServer({ name: 'fixture-patterns', version: '1.0.0' })

for (const pattern of PATTERNS) {
  const html = readFileSync(join(here, `patterns/${pattern}.html`), 'utf8')
  const uri = `ui://${pattern}`

  server.registerResource(pattern, uri, {}, async () => ({
    contents: [
      { uri, mimeType: 'text/html;profile=mcp-app', text: html, _meta: { ui: { csp: {}, permissions: {} } } },
    ],
  }))

  server.registerTool(
    pattern.replaceAll('-', '_'),
    {
      description: `Init pattern: ${pattern}`,
      inputSchema: {},
      _meta: { ui: { resourceUri: uri, visibility: ['model', 'app'] } },
    },
    async () => ({ content: [{ type: 'text', text: 'cached value' }] }),
  )
}

await server.connect(new StdioServerTransport())
