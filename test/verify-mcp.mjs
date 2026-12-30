import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const __filename = fileURLToPath(import.meta.url);
const ROOT_DIR = path.resolve(path.dirname(__filename), "..");
const CLI_PATH = path.join(ROOT_DIR, "bin", "cli.js");

const C2PA_UUID = Buffer.from([
  0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c,
  0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4, 0x81,
]);

function buildTestFlaggedWavFile(outPath) {
  const sr = 48000;
  const dur = 2.2;
  const n = Math.floor(sr * dur);
  const pcmBytes = n * 2;
  const c2paPayload = Buffer.alloc(24);
  C2PA_UUID.copy(c2paPayload, 0);
  const infoBuf = Buffer.from("INFOICMT\x12\x00\x00\x00made with suno; v4ISFT\x0e\x00\x00\x00Lavf62.3.100\x00\x00", "ascii");
  const total = 12 + 24 + (8 + c2paPayload.length) + (8 + infoBuf.length) + (8 + pcmBytes);
  const buf = Buffer.alloc(total);

  let p = 0;
  buf.write("RIFF", p, "ascii"); buf.writeUInt32LE(total - 8, p + 4); buf.write("WAVE", p + 8, "ascii"); p += 12;
  buf.write("fmt ", p, "ascii"); buf.writeUInt32LE(16, p + 4);
  buf.writeUInt16LE(1, p + 8); buf.writeUInt16LE(1, p + 10);
  buf.writeUInt32LE(sr, p + 12); buf.writeUInt32LE(sr * 2, p + 16);
  buf.writeUInt16LE(2, p + 20); buf.writeUInt16LE(16, p + 22); p += 24;
  buf.write("c2pa", p, "ascii"); buf.writeUInt32LE(c2paPayload.length, p + 4); c2paPayload.copy(buf, p + 8); p += 8 + c2paPayload.length;
  buf.write("LIST", p, "ascii"); buf.writeUInt32LE(infoBuf.length, p + 4); infoBuf.copy(buf, p + 8); p += 8 + infoBuf.length;
  buf.write("data", p, "ascii"); buf.writeUInt32LE(pcmBytes, p + 4); p += 8;

  const freqs = [180, 360, 720, 1440, 2880, 5200, 8400, 11800, 14200, 15100];
  const floatSamples = new Float32Array(n);
  let maxA = 0;
  for (let i = 0; i < n; i++) {
    const t = i / sr;
    if ((t >= 0.65 && t <= 0.88) || (t >= 1.42 && t <= 1.65)) continue;
    let s = 0;
    for (let k = 0; k < freqs.length; k++) {
      s += Math.sin(2 * Math.PI * freqs[k] * t + k * 0.57) * (0.28 / (1 + k * 0.12));
    }
    floatSamples[i] = s;
    if (Math.abs(s) > maxA) maxA = Math.abs(s);
  }
  const scale = maxA > 0 ? 0.94 / maxA : 1;
  for (let i = 0; i < n; i++) {
    const v = floatSamples[i] * scale;
    buf.writeInt16LE(Math.max(-32767, Math.min(32767, Math.round(v * 32767))), p + i * 2);
  }
  fs.writeFileSync(outPath, buf);
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "voxerase-mcp-test-"));
  const demoWav = path.join(tmpDir, "suno_c2pa_16khz_obs_gate.wav");
  buildTestFlaggedWavFile(demoWav);

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [CLI_PATH],
  });

  const client = new Client(
    { name: "voxerase-mcp-verifier", version: "1.0.0" },
    { capabilities: {} }
  );

  try {
    await client.connect(transport);

    const { tools } = await client.listTools();
    const names = tools.map((t) => t.name);
    console.log("[PASS] Connected to stdio MCP server. Tools registered:", names);

    for (const expected of [
      "inspect_audio_provenance",
      "check_acx_and_loudness",
      "check_nyquist_shelf",
    ]) {
      if (!names.includes(expected)) {
        throw new Error(`Missing required MCP tool: ${expected}`);
      }
    }

    // 1. Test inspect_audio_provenance
    const res1 = await client.callTool({
      name: "inspect_audio_provenance",
      arguments: { file_path: demoWav },
    });
    const out1 = JSON.parse(res1.content[0].text);
    if (!out1.c2pa_content_credentials.detected || !out1.ai_generator_signatures.matched_generators.includes("Suno")) {
      throw new Error("inspect_audio_provenance failed to flag C2PA + Suno");
    }
    console.log("[PASS] inspect_audio_provenance:", out1.summary);

    // 2. Test check_acx_and_loudness
    const res2 = await client.callTool({
      name: "check_acx_and_loudness",
      arguments: { file_path: demoWav },
    });
    const out2 = JSON.parse(res2.content[0].text);
    if (!out2.obs_noise_gate_and_silence.flagged || out2.obs_noise_gate_and_silence.chops_below_minus80_dbfs < 2) {
      throw new Error("check_acx_and_loudness failed to detect <-80 dBFS OBS gate chops");
    }
    console.log(
      "[PASS] check_acx_and_loudness:",
      `LUFS=${out2.loudness_metrics.integrated_lufs}, TP=${out2.loudness_metrics.true_peak_dbtp} dBTP, <-80dBFS chops=${out2.obs_noise_gate_and_silence.chops_below_minus80_dbfs}`
    );

    // 3. Test check_nyquist_shelf (Fake-Lossless / 16 kHz AI shelf detection)
    const res3 = await client.callTool({
      name: "check_nyquist_shelf",
      arguments: { file_path: demoWav },
    });
    const out3 = JSON.parse(res3.content[0].text);
    if (!out3.ai_spectral_shelf.detected || !out3.fake_flac_or_upsample_audit.fake_lossless_suspected) {
      throw new Error("check_nyquist_shelf failed to detect 16 kHz AI shelf & Fake-Lossless container");
    }
    console.log("[PASS] check_nyquist_shelf:", out3.fake_flac_or_upsample_audit.detail);

    // 4. Optional real-file verification if workspace audio files exist
    const realMp3 = "c:\\voxerase_lab\\human.mp3";
    if (fs.existsSync(realMp3)) {
      const mp3Loud = JSON.parse(
        (await client.callTool({ name: "check_acx_and_loudness", arguments: { file_path: realMp3 } })).content[0].text
      );
      console.log("[PASS] Real MP3 check_acx_and_loudness:", mp3Loud.file.name, mp3Loud.loudness_metrics || mp3Loud.container_framing_check);
    }

    console.log("[ALL MCP VERIFICATION CHECKS PASSED]");
  } finally {
    await client.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("[MCP TEST FAILED]", err);
  process.exit(1);
});
