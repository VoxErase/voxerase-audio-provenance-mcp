# `voxerase-audio-provenance-mcp` — Local Audio Provenance, C2PA, LUFS & ACX MCP Server

**`voxerase-audio-provenance-mcp`** is an open-source, zero-cloud-cost Model Context Protocol (`@modelcontextprotocol/sdk`) stdio server that gives **Claude Desktop**, **Cursor**, **Google Antigravity**, **Windsurf**, and **VS Code** agents three deterministic, `100%` local audio and `.mp4` diagnostic tools — requiring **zero API keys**, **zero file uploads**, and **`$0.00` cloud spend**.

Built by **[VoxErase](https://voxerase.com/)** alongside our **[2026 AI Audio Detection & Loudness Benchmarks](https://voxerase.com/research/2026-ai-audio-detection-benchmarks/)**.

---

## 3 Local Audio Forensics & Mastering QA Tools

All three tools declare `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false` in the MCP tool manifest:

### 1. `inspect_audio_provenance(file_path)`
Slices local binary head and tail container windows (`512 KB + 512 KB`) to audit `.wav`, `.mp3`, `.flac`, `.m4a`, `.opus`, `.ogg`, `.mp4`, and `.mov` files in milliseconds:
- **C2PA / JUMBF Content Credentials:** Detects the official ISO/IEC 19566-5 JUMBF UUID (`d8fec3d6-1b0e-483c-9297-5828877ec481`), RIFF `c2pa` / `jumb` chunks, ISO-BMFF `jumb` / `jumd` boxes, and C2PA Claim URNs with exact hexadecimal byte offsets.
- **AI Generator Signatures:** Scans UTF-8 and UTF-16LE/BE null-interleaved ID3v2, RIFF `LIST INFO` / `iXML`, Vorbis/Opus comments, and MP4 atoms for **Suno**, **Udio**, **ElevenLabs**, **OpenAI Audio / TTS**, **Google SynthID / Lyria**, and **Meta AudioCraft / MusicGen**.
- **Toolchain & Framing Specs:** Reports container sample rate, channels, bit depth, duration, MP3 `CBR` vs `VBR` framing (`Xing` / `Info` / `VBRI` + multi-frame walk), `LAME` / `FFmpeg (Lavf/Lavc)` / DAW stamps, and `SHA-256` digest.

### 2. `check_acx_and_loudness(file_path)`
Runs local PCM loudness and silence gating verification across both music streaming and audiobook broadcast specifications:
- **ITU-R BS.1770-4 Integrated Loudness (LUFS)** (two-stage K-weighted biquad filter with `-70 LUFS` absolute and `-10 LU` relative gating).
- **4x-Oversampled Inter-Sample True Peak (`dBTP`)** (Catmull-Rom cubic interpolation) + sample peak (`dBFS`).
- **`<-80 dBFS` OBS Noise-Gate Chops & `<-85 dBFS` Dead-Zero Vacuums:** Flags unnatural digital-vacuum gaps caused by harsh strip-silence gates or stitched TTS pauses.
- **All 6 Audible ACX Audiobook QA Gates:** `-23.0 to -18.0 dB` unweighted RMS, `<= -3.0 dBTP` peak ceiling, `<= -60.0 dBFS` natural room floor without `<-80 dBFS` gate chops, `44.1 kHz` sample rate, `>= 192 kbps` Constant Bitrate (`CBR`) MP3 framing, and channel layout check — plus **Spotify / YouTube (`-14.0 LUFS` / `<= -1.0 dBTP`)** gain-penalty calculation.

### 3. `check_nyquist_shelf(file_path)`
Computes a `2048`-point Hann-windowed FFT across active program windows to audit high-frequency spectral integrity:
- **`12 kHz` & `16 kHz` AI Spectral Shelf Detector:** Measures sub-band energy (`2.5–7.5 kHz`, `8.5–11.4 kHz`, `12.6–15.4 kHz`, `13.2–15.6 kHz`, `16.6–20.2 kHz`, `20.2–22.0 kHz`) to flag steep vocoder or lossy transcode brickwall cliffs.
- **Fake-FLAC & Upsampled WAV Verifier:** Detects lossless `.flac` or `.wav` (`>= 44.1 kHz`) containers whose real acoustic energy cuts off sharply at `12 kHz` or `16 kHz` (`FAKE_LOSSLESS_OR_AI_UPSAMPLE_FLAGGED`).

---

## Quickstart Configuration (`npx` — Zero API Keys Required)

### Claude Desktop (`claude_desktop_config.json`) / Cursor (`.cursor/mcp.json`) / Antigravity

```json
{
  "mcpServers": {
    "voxerase-audio-provenance": {
      "command": "npx",
      "args": ["-y", "voxerase-audio-provenance-mcp"]
    }
  }
}
```

### Run From Local Clone

```bash
git clone https://github.com/VoxErase/voxerase-audio-provenance-mcp.git
cd voxerase-audio-provenance-mcp
npm install
npm test
```

```json
{
  "mcpServers": {
    "voxerase-audio-provenance": {
      "command": "node",
      "args": ["/absolute/path/to/voxerase-audio-provenance-mcp/bin/cli.js"]
    }
  }
}
```

> **Codec Note:** `.wav` (`16/24/32-bit` PCM & `32/64-bit` IEEE Float) is decoded in pure JavaScript with zero system binaries. For PCM loudness and FFT shelf analysis on compressed `.mp3`, `.flac`, `.m4a`, `.opus`, `.ogg`, `.mp4`, and `.mov` files, install `ffmpeg` on your `PATH` (or pass `FFMPEG_PATH` in `env`). Binary `inspect_audio_provenance` works on all formats with zero external binaries.

---

## Example Agent Prompts

- *"Use `inspect_audio_provenance` on `./renders/intro_voiceover.mp4` and check whether C2PA JUMBF or ElevenLabs metadata is present."*
- *"Run `check_acx_and_loudness` across Chapter 1 (`./chapter01.mp3`) and tell me which of the 6 Audible ACX gates fail."*
- *"Run `check_nyquist_shelf` on `./masters/track01.flac` to verify it is a genuine 48 kHz lossless bounce and not an upsampled 16 kHz AI or MP3 transcode."*

---

## Free Browser Checkers & 48 kHz Mastering Studio

Need visual browser spectrograms, `48 kHz / 24-bit` AI music mastering, or zero-re-encode `4K MP4` voiceover cleaning?

- **[VoxErase 48 kHz Audio Mastering & Provenance Studio](https://voxerase.com/)**
- **[2026 AI Audio Detection & Loudness Benchmarks](https://voxerase.com/research/2026-ai-audio-detection-benchmarks/)**
- **[Free C2PA & AI Audio Metadata Inspector](https://voxerase.com/tools/c2pa-metadata-inspector/)**
- **[Free ITU-R BS.1770-4 LUFS & True Peak Meter](https://voxerase.com/tools/lufs-loudness-meter/)**
- **[Free Audible ACX 6-Gate Audiobook Checker](https://voxerase.com/tools/acx-audio-checker/)**
- **[Free 0–24 kHz Audio Spectrogram & Cutoff Analyzer](https://voxerase.com/tools/audio-spectrogram-analyzer/)**
- **[Free Robotic Silence & OBS Noise-Gate Checker](https://voxerase.com/tools/silence-and-gate-checker/)**
- **[Free 4K MP4 & MOV to 16-Bit WAV Extractor](https://voxerase.com/tools/extract-audio-from-video/)**

---

## License

MIT License — Copyright (c) 2026 [VoxErase](https://voxerase.com/).
