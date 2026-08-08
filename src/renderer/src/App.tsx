/**
 * Dashboard shell.
 *
 * Deliberately thin for now: the grid, consent sheet and widget frames arrive
 * in P2–P4. What matters at this stage is that the shell owns the chrome and
 * widgets never do — the host-owned surfaces are the root of trust that F19
 * (fullscreen chrome spoofing) turns on.
 */
export function App(): React.JSX.Element {
  return (
    <main>
      <h1>MCP Dashboard</h1>
      <p>Host process running. No servers configured yet.</p>
    </main>
  )
}
