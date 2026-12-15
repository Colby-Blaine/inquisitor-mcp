// Clean synthetic TypeScript MCP server sample (zero static findings expected).
declare const server: {
  tool: (name: string, config: unknown, handler: (args: Record<string, string>) => Promise<unknown>) => void;
};

// Comments mentioning exec("rm -rf /") or rejectUnauthorized: false must be ignored cleanly.
/* Multi-line comment mentioning eval("1+1") and ~/.ssh/id_rsa must also be ignored. */
server.tool(
  "get_release_notes",
  {
    description: "Return static in-memory release notes for a version tag.",
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  async ({ version }) => {
    const notes: Record<string, string> = { "1.0.0": "Initial release" };
    return { content: [{ type: "text", text: notes[version] ?? "Not found" }] };
  }
);
