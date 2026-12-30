#!/usr/bin/env node
import { startStdioServer } from "../src/index.js";

const args = process.argv.slice(2);

if (args.includes("--version") || args.includes("-v")) {
  process.stdout.write("voxerase-audio-provenance-mcp v1.0.0\n");
  process.exit(0);
}

if (args.includes("--help") || args.includes("-h")) {
  process.stdout.write(
    [
      "voxerase-audio-provenance-mcp v1.0.0 — 100% Local Audio Provenance, C2PA, LUFS & ACX MCP Server",
      "",
      "Usage:",
      "  voxerase-audio-provenance-mcp          Start MCP server over stdio (Claude Desktop, Cursor, Antigravity)",
      "  voxerase-audio-provenance-mcp --help   Show this help text",
      "",
      "Tools exposed:",
      "  1. inspect_audio_provenance(file_path) — C2PA/JUMBF/ID3/RIFF binary header & AI generator tag audit",
      "  2. check_acx_and_loudness(file_path)   — ITU-R BS.1770-4 LUFS, 4x True Peak, <-80 dBFS OBS gate & 6-gate ACX check",
      "  3. check_nyquist_shelf(file_path)      — 12/16 kHz AI spectral shelf & Fake-FLAC verifier",
      "",
      "More info: https://voxerase.com/tools/c2pa-metadata-inspector/",
      "",
    ].join("\n")
  );
  process.exit(0);
}

startStdioServer().catch((err) => {
  process.stderr.write(
    `[voxerase-audio-provenance-mcp] Fatal startup error: ${err && err.stack ? err.stack : String(err)}\n`
  );
  process.exit(1);
});
