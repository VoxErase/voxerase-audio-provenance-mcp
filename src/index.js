import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  inspectAudioProvenance,
  checkAcxAndLoudness,
  checkNyquistShelf,
} from "./audio-forensics.js";

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export function createVoxEraseMcpServer() {
  const server = new McpServer({
    name: "voxerase-audio-provenance-mcp",
    version: "1.0.0",
  });

  server.tool(
    "inspect_audio_provenance",
    "Audit a local audio or video file (.wav, .mp3, .flac, .m4a, .opus, .ogg, .mp4, .mov) 100% locally for ISO-19566-5 C2PA JUMBF Content Credentials (UUID d8fec3d6-1b0e-483c-9297-5828877ec481), ID3v2/RIFF/ISO-BMFF AI generator tags (Suno, Udio, ElevenLabs, OpenAI, SynthID, AudioCraft), LAME/FFmpeg encoder stamps, container specs, and SHA-256 hash. Zero uploads, $0 cloud cost.",
    {
      file_path: z
        .string()
        .min(1)
        .describe("Absolute or relative local filesystem path to the audio or MP4/MOV file to inspect."),
    },
    READ_ONLY_ANNOTATIONS,
    async ({ file_path }) => {
      try {
        const result = inspectAudioProvenance(file_path);
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(result, null, 2),
            },
          ],
        };
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `inspect_audio_provenance failed: ${err && err.message ? err.message : String(err)}`,
            },
          ],
        };
      }
    }
  );

  server.tool(
    "check_acx_and_loudness",
    "Measure ITU-R BS.1770-4 K-weighted Integrated LUFS, 4x-oversampled inter-sample True Peak (dBTP), unweighted RMS (dB), <-80 dBFS OBS noise-gate chops, <-85 dBFS dead-zero TTS vacuum gaps, Spotify/YouTube (-14 LUFS / -1 dBTP) readiness, and all 6 Audible ACX audiobook QA gates 100% locally.",
    {
      file_path: z
        .string()
        .min(1)
        .describe("Absolute or relative local filesystem path to the audio or MP4/MOV file to measure."),
    },
    READ_ONLY_ANNOTATIONS,
    async ({ file_path }) => {
      try {
        const result = checkAcxAndLoudness(file_path);
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(result, null, 2),
            },
          ],
        };
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `check_acx_and_loudness failed: ${err && err.message ? err.message : String(err)}`,
            },
          ],
        };
      }
    }
  );

  server.tool(
    "check_nyquist_shelf",
    "Run a 100% local 2048-point Hann-windowed FFT spectral audit on a local audio or video file to detect 12 kHz and 16 kHz AI vocoder/transcode Nyquist shelves and verify whether lossless FLAC or WAV files are authentic full-band recordings or upsampled Fake-FLAC transcodes.",
    {
      file_path: z
        .string()
        .min(1)
        .describe("Absolute or relative local filesystem path to the audio or MP4/MOV file to analyze."),
    },
    READ_ONLY_ANNOTATIONS,
    async ({ file_path }) => {
      try {
        const result = checkNyquistShelf(file_path);
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(result, null, 2),
            },
          ],
        };
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `check_nyquist_shelf failed: ${err && err.message ? err.message : String(err)}`,
            },
          ],
        };
      }
    }
  );

  return server;
}

export async function startStdioServer() {
  const server = createVoxEraseMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  return server;
}
