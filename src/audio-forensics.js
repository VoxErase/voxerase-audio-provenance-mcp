import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";

const SLICE_BYTES = 524288; // 512 KB head + 512 KB tail binary forensic window

// Official ISO/IEC 19566-5 C2PA JUMBF UUID
export const C2PA_UUID_HEX = "d8fec3d6-1b0e-483c-9297-5828877ec481";
const C2PA_UUID = Buffer.from([
  0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c,
  0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4, 0x81,
]);

const AI_GENERATOR_RULES = [
  { label: "Suno", re: /made with suno|suno\.com|suno\.ai|chirp-v[0-9]|suno,\s*inc|\bsuno\s*ai\b/ },
  { label: "Udio", re: /made with udio|udio\.com|uncharted labs|\budio\s*ai\b/ },
  { label: "ElevenLabs", re: /elevenlabs|eleven_multilingual|eleven_turbo|eleven_monolingual|eleven_flash|xi-api/ },
  { label: "OpenAI Audio/TTS", re: /openai\.com|gpt-4o-audio|openai[\s_-]*tts|\btts-1(-hd)?\b|made with openai/ },
  { label: "Google SynthID / Lyria", re: /synthid|musiclm|google[\s_-]*lyria/ },
  { label: "Meta AudioCraft / MusicGen", re: /audiocraft|musicgen/ },
  { label: "AI Voice TTS", re: /cartesia\.ai|play\.ht|heygen|murf\.ai|kokoro[\s_-]*tts|bark[\s_-]*tts/ },
];

const DAW_RULES = [
  { label: "REAPER", re: /\breaper\b/i },
  { label: "Logic Pro", re: /logic pro/i },
  { label: "Ableton Live", re: /ableton/i },
  { label: "Pro Tools", re: /pro tools/i },
  { label: "FL Studio", re: /fl studio/i },
  { label: "Adobe Audition", re: /adobe audition/i },
  { label: "Audacity", re: /audacity/i },
];

let cachedFfmpegPath = undefined;

function resolveLocalFfmpeg() {
  if (cachedFfmpegPath !== undefined) return cachedFfmpegPath;

  const candidates = [];
  if (process.env.FFMPEG_PATH) candidates.push(process.env.FFMPEG_PATH);
  candidates.push("ffmpeg");

  // Windows ffmpeg-static-nodejs cache auto-discovery if installed locally
  if (process.platform === "win32" && process.env.LOCALAPPDATA) {
    const cacheRoot = path.join(process.env.LOCALAPPDATA, "ffmpeg-static-nodejs", "Cache");
    if (fs.existsSync(cacheRoot)) {
      try {
        for (const sub of fs.readdirSync(cacheRoot)) {
          const exe = path.join(cacheRoot, sub, "ffmpeg.exe");
          if (fs.existsSync(exe)) candidates.push(exe);
          const nestedDir = path.join(cacheRoot, sub);
          if (fs.statSync(nestedDir).isDirectory()) {
            for (const inner of fs.readdirSync(nestedDir)) {
              if (inner.toLowerCase() === "ffmpeg.exe") {
                candidates.push(path.join(nestedDir, inner));
              }
            }
          }
        }
      } catch {}
    }
  }

  for (const bin of candidates) {
    try {
      const res = spawnSync(bin, ["-version"], { stdio: "ignore", timeout: 3000 });
      if (res.status === 0) {
        cachedFfmpegPath = bin;
        return bin;
      }
    } catch {}
  }

  cachedFfmpegPath = null;
  return null;
}

function assertReadableFile(filePath) {
  if (!filePath || typeof filePath !== "string") {
    throw new Error("file_path must be a non-empty string path to a local audio or video file.");
  }
  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath)) {
    throw new Error(`File does not exist: ${absPath}`);
  }
  const stat = fs.statSync(absPath);
  if (!stat.isFile()) {
    throw new Error(`Path is not a regular file: ${absPath}`);
  }
  return { absPath, stat };
}

function readHeadAndTail(absPath, fileSize) {
  const fd = fs.openSync(absPath, "r");
  try {
    const headLen = Math.min(fileSize, SLICE_BYTES);
    const headBuf = Buffer.allocUnsafe(headLen);
    fs.readSync(fd, headBuf, 0, headLen, 0);

    let tailBuf = null;
    let tailOffset = 0;
    if (fileSize > SLICE_BYTES) {
      tailOffset = Math.max(SLICE_BYTES, fileSize - SLICE_BYTES);
      const tailLen = fileSize - tailOffset;
      if (tailLen > 0) {
        tailBuf = Buffer.allocUnsafe(tailLen);
        fs.readSync(fd, tailBuf, 0, tailLen, tailOffset);
      }
    }
    return { headBuf, tailBuf, tailOffset };
  } finally {
    fs.closeSync(fd);
  }
}

function computeSha256(absPath, fileSize, maxBytes = 64 * 1024 * 1024) {
  const fd = fs.openSync(absPath, "r");
  try {
    const hash = crypto.createHash("sha256");
    const chunk = Buffer.allocUnsafe(65536);
    let pos = 0;
    const limit = Math.min(fileSize, maxBytes);
    while (pos < limit) {
      const n = fs.readSync(fd, chunk, 0, Math.min(chunk.length, limit - pos), pos);
      if (n <= 0) break;
      hash.update(chunk.subarray(0, n));
      pos += n;
    }
    return hash.digest("hex");
  } finally {
    fs.closeSync(fd);
  }
}

function extractNormalizedStrings(buf) {
  const latin = buf.toString("latin1");
  const deNull = latin.replace(/([\x20-\x7E])\x00(?=[\x20-\x7E])/g, "$1");
  return { deNull, normLower: deNull.toLowerCase() };
}

function detectC2paMarkers(buf, fileSize, baseOffset) {
  const findings = [];
  const uuidIdx = buf.indexOf(C2PA_UUID);
  if (uuidIdx !== -1) {
    findings.push({
      marker_type: "C2PA JUMBF UUID",
      uuid: C2PA_UUID_HEX,
      byte_offset_hex: "0x" + (baseOffset + uuidIdx).toString(16).toUpperCase(),
    });
  }

  if (baseOffset === 0 && buf.length >= 12 && buf.toString("ascii", 0, 4) === "RIFF") {
    let off = 12;
    while (off + 8 <= buf.length) {
      const id = buf.toString("ascii", off, off + 4).toLowerCase();
      const sz = buf.readUInt32LE(off + 4);
      if (id === "c2pa" || id === "jumb") {
        findings.push({
          marker_type: `RIFF '${id.toUpperCase()}' Chunk`,
          uuid: uuidIdx !== -1 ? C2PA_UUID_HEX : null,
          byte_offset_hex: "0x" + off.toString(16).toUpperCase(),
        });
      }
      if (sz === 0 || sz > fileSize) break;
      off += 8 + sz + (sz & 1);
    }
  }

  const isIsoBmff = baseOffset === 0 && buf.length >= 12 && buf.toString("ascii", 4, 8) === "ftyp";
  for (let i = 0; i + 12 <= buf.length; i++) {
    const c0 = buf[i + 4];
    if (c0 !== 0x6a && c0 !== 0x63) continue;
    const tag = buf.toString("ascii", i + 4, i + 8);
    if (tag !== "jumb" && tag !== "jumd" && tag !== "c2pa") continue;
    const boxSize = buf.readUInt32BE(i);
    if (boxSize === 1 || (boxSize >= 16 && boxSize <= fileSize)) {
      const next4 = buf.toString("ascii", i + 8, i + 12);
      const localUuid = buf.subarray(i, Math.min(buf.length, i + 96)).indexOf(C2PA_UUID) !== -1;
      if (
        (isIsoBmff && (tag === "jumb" || tag === "jumd" || tag === "c2pa")) ||
        (tag === "jumb" && next4 === "jumd") ||
        localUuid
      ) {
        findings.push({
          marker_type: `ISO-BMFF JUMBF Box ('${tag}')`,
          uuid: localUuid ? C2PA_UUID_HEX : null,
          byte_offset_hex: "0x" + (baseOffset + i).toString(16).toUpperCase(),
        });
        break;
      }
    }
  }

  return findings;
}

function parseMp3Framing(headBuf, fileSize) {
  let mp3Start = 0;
  let id3Version = null;
  if (headBuf.length >= 10 && headBuf.toString("ascii", 0, 3) === "ID3") {
    id3Version = `ID3v2.${headBuf[3]}.${headBuf[4]}`;
    const id3Bytes =
      ((headBuf[6] & 0x7f) << 21) |
      ((headBuf[7] & 0x7f) << 14) |
      ((headBuf[8] & 0x7f) << 7) |
      (headBuf[9] & 0x7f);
    mp3Start = 10 + id3Bytes;
  }

  const SR_TABLE = { 3: [44100, 48000, 32000], 2: [22050, 24000, 16000], 0: [11025, 12000, 8000] };
  const BR_V1 = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0];
  const BR_V2 = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0];
  const CH_MODES = ["Stereo", "Joint Stereo", "Dual Channel", "Mono"];

  let firstSync = -1;
  const searchEnd = Math.min(headBuf.length - 4, mp3Start + 32768);
  for (let i = Math.min(mp3Start, Math.max(0, headBuf.length - 4)); i < searchEnd; i++) {
    if (headBuf[i] === 0xff && (headBuf[i + 1] & 0xe0) === 0xe0) {
      const ver = (headBuf[i + 1] >> 3) & 0x03;
      const layer = (headBuf[i + 1] >> 1) & 0x03;
      const brIdx = (headBuf[i + 2] >> 4) & 0x0f;
      const srIdx = (headBuf[i + 2] >> 2) & 0x03;
      if (ver !== 1 && layer === 1 && brIdx > 0 && brIdx < 15 && srIdx < 3 && SR_TABLE[ver]) {
        firstSync = i;
        break;
      }
    }
  }
  if (firstSync === -1) return null;

  const ver = (headBuf[firstSync + 1] >> 3) & 0x03;
  const srIdx = (headBuf[firstSync + 2] >> 2) & 0x03;
  const chMode = (headBuf[firstSync + 3] >> 6) & 0x03;
  const sampleRate = SR_TABLE[ver][srIdx];
  const spf = ver === 3 ? 1152 : 576;
  const channels = chMode === 3 ? 1 : 2;

  let xingTag = null;
  let totalFrames = null;
  const sideInfo = ver === 3 ? (chMode === 3 ? 17 : 32) : (chMode === 3 ? 9 : 17);
  const xingOff = firstSync + 4 + sideInfo;
  if (xingOff + 16 <= headBuf.length) {
    const t = headBuf.toString("ascii", xingOff, xingOff + 4);
    if (t === "Xing" || t === "Info") {
      xingTag = t;
      if (headBuf.readUInt32BE(xingOff + 4) & 0x01) {
        totalFrames = headBuf.readUInt32BE(xingOff + 8);
      }
    }
  }
  const vbriOff = firstSync + 4 + 32;
  if (!xingTag && vbriOff + 26 <= headBuf.length && headBuf.toString("ascii", vbriOff, vbriOff + 4) === "VBRI") {
    xingTag = "VBRI";
    totalFrames = headBuf.readUInt32BE(vbriOff + 14);
  }

  let pos = firstSync;
  let framesScanned = 0;
  let sumKbps = 0;
  let minKbps = Infinity;
  let maxKbps = 0;
  const bitrates = new Map();

  while (pos + 4 <= headBuf.length && framesScanned < 900) {
    if (headBuf[pos] !== 0xff || (headBuf[pos + 1] & 0xe0) !== 0xe0) break;
    const fVer = (headBuf[pos + 1] >> 3) & 0x03;
    const fLayer = (headBuf[pos + 1] >> 1) & 0x03;
    const brIdx = (headBuf[pos + 2] >> 4) & 0x0f;
    const fSrIdx = (headBuf[pos + 2] >> 2) & 0x03;
    const pad = (headBuf[pos + 2] >> 1) & 0x01;
    if (fVer !== ver || fLayer !== 1 || brIdx === 0 || brIdx === 15 || fSrIdx !== srIdx) break;
    const kbps = ver === 3 ? BR_V1[brIdx] : BR_V2[brIdx];
    const frameBytes = Math.floor(((spf / 8) * (kbps * 1000)) / sampleRate) + pad;
    if (frameBytes < 24) break;
    if (!(framesScanned === 0 && xingTag)) {
      sumKbps += kbps;
      if (kbps < minKbps) minKbps = kbps;
      if (kbps > maxKbps) maxKbps = kbps;
      bitrates.set(kbps, (bitrates.get(kbps) || 0) + 1);
    }
    framesScanned++;
    pos += frameBytes;
  }

  const counted = xingTag ? Math.max(0, framesScanned - 1) : framesScanned;
  if (counted === 0) {
    const bIdx = (headBuf[firstSync + 2] >> 4) & 0x0f;
    minKbps = maxKbps = sumKbps = ver === 3 ? BR_V1[bIdx] : BR_V2[bIdx];
  }
  const avgKbps = counted > 0 ? Math.round(sumKbps / counted) : minKbps;
  const hasVariableFrames = bitrates.size > 1 && maxKbps !== minKbps;
  const isVbr = hasVariableFrames || xingTag === "VBRI" || (xingTag === "Xing" && counted < 8);
  const bitrateMode = isVbr ? "VBR" : "CBR";
  const duration = totalFrames
    ? (totalFrames * spf) / sampleRate
    : avgKbps > 0
      ? ((fileSize - mp3Start) * 8) / (avgKbps * 1000)
      : null;

  return {
    container: "MP3",
    isLossless: false,
    sampleRate,
    channels,
    channelMode: CH_MODES[chMode],
    bitDepth: null,
    duration,
    id3Version,
    mp3AudioOffset: mp3Start,
    bitrateMode,
    nominalKbps: avgKbps,
    minKbps,
    maxKbps,
  };
}

function parseContainerSpecs(headBuf, tailBuf, fileSize) {
  if (headBuf.length < 16) {
    return { container: "Unknown", isLossless: false, sampleRate: null, channels: null, bitDepth: null, duration: null };
  }

  // RIFF WAVE
  if (headBuf.toString("ascii", 0, 4) === "RIFF" && headBuf.toString("ascii", 8, 12) === "WAVE") {
    let off = 12, fmt = null, dataBytes = null;
    const chunks = [];
    while (off + 8 <= headBuf.length) {
      const id = headBuf.toString("ascii", off, off + 4);
      const sz = headBuf.readUInt32LE(off + 4);
      chunks.push(id.trim());
      if (id === "fmt " && off + 24 <= headBuf.length) {
        let formatTag = headBuf.readUInt16LE(off + 8);
        const channels = headBuf.readUInt16LE(off + 10);
        const sampleRate = headBuf.readUInt32LE(off + 12);
        const bitsPerSample = headBuf.readUInt16LE(off + 22);
        if (formatTag === 0xfffe && sz >= 40) formatTag = headBuf.readUInt16LE(off + 32);
        fmt = { formatTag, channels, sampleRate, bitsPerSample };
      } else if (id === "data") {
        dataBytes = Math.min(sz, Math.max(0, fileSize - (off + 8)));
        break;
      }
      if (sz === 0 || sz > fileSize) break;
      off += 8 + sz + (sz & 1);
    }
    if (fmt) {
      const bpf = fmt.channels * (fmt.bitsPerSample >> 3);
      const payload = dataBytes !== null ? dataBytes : Math.max(0, fileSize - 44);
      return {
        container: "WAV (RIFF)",
        isLossless: true,
        sampleRate: fmt.sampleRate,
        channels: fmt.channels,
        bitDepth: fmt.bitsPerSample,
        riffChunks: chunks,
        duration: bpf > 0 && fmt.sampleRate > 0 ? payload / (bpf * fmt.sampleRate) : null,
      };
    }
  }

  // FLAC
  if (headBuf.toString("ascii", 0, 4) === "fLaC" && headBuf.length >= 26) {
    const sr = (headBuf[18] << 12) | (headBuf[19] << 4) | (headBuf[20] >> 4);
    const ch = ((headBuf[20] >> 1) & 0x07) + 1;
    const bps = (((headBuf[20] & 0x01) << 4) | (headBuf[21] >> 4)) + 1;
    const totalSamples = (headBuf[21] & 0x0f) * 4294967296 + headBuf.readUInt32BE(22);
    return {
      container: "FLAC",
      isLossless: true,
      sampleRate: sr,
      channels: ch,
      bitDepth: bps,
      duration: sr > 0 && totalSamples > 0 ? totalSamples / sr : null,
    };
  }

  // Ogg Opus / Vorbis
  if (headBuf.toString("ascii", 0, 4) === "OggS") {
    const ascii = headBuf.subarray(0, Math.min(headBuf.length, 512)).toString("latin1");
    let container = "OGG", sr = null, ch = null, granRate = null;
    const oIdx = ascii.indexOf("OpusHead");
    if (oIdx !== -1 && oIdx + 16 <= headBuf.length) {
      container = "OPUS (Ogg)";
      ch = headBuf[oIdx + 9];
      const origSr = headBuf.readUInt32LE(oIdx + 12);
      sr = origSr >= 8000 && origSr <= 192000 ? origSr : 48000;
      granRate = 48000;
    } else {
      const vIdx = ascii.indexOf("\x01vorbis");
      if (vIdx !== -1 && vIdx + 16 <= headBuf.length) {
        container = "OGG Vorbis";
        ch = headBuf[vIdx + 11];
        sr = headBuf.readUInt32LE(vIdx + 12);
        granRate = sr;
      }
    }
    let duration = null;
    const search = tailBuf || headBuf;
    for (let i = search.length - 27; i >= 0; i--) {
      if (search[i] === 0x4f && search[i + 1] === 0x67 && search[i + 2] === 0x67 && search[i + 3] === 0x53) {
        const gran = Number(search.readBigInt64LE(i + 6));
        if (gran > 0 && granRate) { duration = gran / granRate; break; }
      }
    }
    return { container, isLossless: false, sampleRate: sr, channels: ch, bitDepth: null, duration };
  }

  // ISO-BMFF (MP4 / M4A / MOV)
  if (headBuf.toString("ascii", 4, 8) === "ftyp") {
    const majorBrand = headBuf.toString("ascii", 8, 12).trim();
    const combined = tailBuf ? Buffer.concat([headBuf, tailBuf]) : headBuf;
    let duration = null, sampleRate = null, channels = null;
    const mvhdIdx = combined.indexOf(Buffer.from("mvhd", "ascii"));
    if (mvhdIdx >= 4 && mvhdIdx + 28 <= combined.length) {
      const v = combined[mvhdIdx + 4];
      if (v === 0) {
        const ts = combined.readUInt32BE(mvhdIdx + 16);
        const du = combined.readUInt32BE(mvhdIdx + 20);
        if (ts > 0 && du > 0 && du < 0xffffffff) duration = du / ts;
      } else if (v === 1 && mvhdIdx + 36 <= combined.length) {
        const ts = combined.readUInt32BE(mvhdIdx + 24);
        const du = Number(combined.readBigUInt64BE(mvhdIdx + 28));
        if (ts > 0 && du > 0) duration = du / ts;
      }
    }
    const mp4aIdx = combined.indexOf(Buffer.from("mp4a", "ascii"));
    if (mp4aIdx >= 4 && mp4aIdx + 32 <= combined.length) {
      const ch = combined.readUInt16BE(mp4aIdx + 20);
      const sr = combined.readUInt16BE(mp4aIdx + 28);
      if (sr >= 8000 && sr <= 96000) sampleRate = sr;
      if (ch >= 1 && ch <= 8) channels = ch;
    }
    const alacIdx = combined.indexOf(Buffer.from("alac", "ascii"));
    return {
      container: majorBrand === "M4A" ? "M4A (ISO-BMFF)" : majorBrand === "qt" ? "MOV (QuickTime)" : `MP4 (${majorBrand || "ISO-BMFF"})`,
      isLossless: alacIdx !== -1,
      sampleRate,
      channels,
      bitDepth: null,
      duration,
    };
  }

  // MP3
  const mp3 = parseMp3Framing(headBuf, fileSize);
  if (mp3) return mp3;

  return { container: "Unknown", isLossless: false, sampleRate: null, channels: null, bitDepth: null, duration: null };
}

function decodeWavBuffer(buf) {
  if (buf.length < 44 || buf.toString("ascii", 0, 4) !== "RIFF" || buf.toString("ascii", 8, 12) !== "WAVE") {
    return null;
  }
  let fmt = null, dataOff = -1, dataLen = 0, off = 12;
  while (off + 8 <= buf.length) {
    const id = buf.toString("ascii", off, off + 4);
    const sz = buf.readUInt32LE(off + 4);
    if (id === "fmt " && sz >= 16 && off + 8 + sz <= buf.length) {
      let formatTag = buf.readUInt16LE(off + 8);
      const channels = buf.readUInt16LE(off + 10);
      const sampleRate = buf.readUInt32LE(off + 12);
      const bitsPerSample = buf.readUInt16LE(off + 22);
      if (formatTag === 0xfffe && sz >= 40) formatTag = buf.readUInt16LE(off + 32);
      fmt = { formatTag, channels, sampleRate, bitsPerSample };
    } else if (id === "data") {
      dataOff = off + 8;
      dataLen = Math.min(sz, buf.length - dataOff);
      break;
    }
    if (sz === 0) break;
    off += 8 + sz + (sz & 1);
  }
  if (!fmt || dataOff < 0 || (fmt.formatTag !== 1 && fmt.formatTag !== 3)) return null;
  const bps = fmt.bitsPerSample >> 3;
  if (![2, 3, 4, 8].includes(bps)) return null;
  const frameSize = bps * fmt.channels;
  const totalFrames = Math.floor(dataLen / frameSize);
  if (totalFrames <= 0) return null;
  const chCount = Math.min(fmt.channels, 2);
  const channels = Array.from({ length: chCount }, () => new Float32Array(totalFrames));
  let p = dataOff;
  for (let i = 0; i < totalFrames; i++) {
    for (let c = 0; c < chCount; c++) {
      if (fmt.formatTag === 1 && fmt.bitsPerSample === 16) {
        channels[c][i] = buf.readInt16LE(p + c * 2) / 32768;
      } else if (fmt.formatTag === 1 && fmt.bitsPerSample === 24) {
        const o = p + c * 3;
        channels[c][i] = (((buf[o + 2] << 24) | (buf[o + 1] << 16) | (buf[o] << 8)) >> 8) / 8388608;
      } else if (fmt.formatTag === 3 && fmt.bitsPerSample === 32) {
        channels[c][i] = buf.readFloatLE(p + c * 4);
      } else if (fmt.formatTag === 1 && fmt.bitsPerSample === 32) {
        channels[c][i] = buf.readInt32LE(p + c * 4) / 2147483648;
      } else {
        channels[c][i] = buf.readDoubleLE(p + c * 8);
      }
    }
    p += frameSize;
  }
  return {
    sampleRate: fmt.sampleRate,
    numberOfChannels: fmt.channels,
    length: totalFrames,
    duration: totalFrames / fmt.sampleRate,
    channels,
    decoder: "native-js-riff-wav",
  };
}

function decodePcmFromFile(absPath, specs) {
  const stat = fs.statSync(absPath);
  if (specs.container === "WAV (RIFF)" && stat.size <= 160 * 1024 * 1024) {
    const wav = decodeWavBuffer(fs.readFileSync(absPath));
    if (wav) return wav;
  }

  const ffmpegBin = resolveLocalFfmpeg();
  if (!ffmpegBin) return null;

  // Decode up to first 180s at untouched native sampleRate into temp-free WAV stdout pipe
  const res = spawnSync(
    ffmpegBin,
    ["-v", "error", "-t", "180", "-i", absPath, "-vn", "-ac", "2", "-c:a", "pcm_f32le", "-f", "wav", "pipe:1"],
    { maxBuffer: 140 * 1024 * 1024, timeout: 25000 }
  );
  if (res.status !== 0 || !res.stdout || res.stdout.length < 44) return null;
  const decoded = decodeWavBuffer(res.stdout);
  if (decoded) decoded.decoder = "local-ffmpeg-pipe";
  return decoded;
}

// ---------------------------------------------------------------------------
// TOOL 1: inspect_audio_provenance(file_path)
// ---------------------------------------------------------------------------

export function inspectAudioProvenance(filePath) {
  const t0 = performance.now();
  const { absPath, stat } = assertReadableFile(filePath);
  const { headBuf, tailBuf, tailOffset } = readHeadAndTail(absPath, stat.size);
  const specs = parseContainerSpecs(headBuf, tailBuf, stat.size);
  const sha256 = computeSha256(absPath, stat.size);

  let headMetaLimit = headBuf.length;
  if (specs.container === "MP3" && typeof specs.mp3AudioOffset === "number") {
    headMetaLimit = Math.min(headBuf.length, specs.mp3AudioOffset + 4096);
  }

  const headText = extractNormalizedStrings(headBuf.subarray(0, headMetaLimit));
  const tailText = tailBuf ? extractNormalizedStrings(tailBuf) : { deNull: "", normLower: "" };
  const combinedNorm = headText.normLower + "\n" + tailText.normLower;
  const combinedDeNull = headText.deNull + "\n" + tailText.deNull;

  const c2paFindings = [
    ...detectC2paMarkers(headBuf, stat.size, 0),
    ...(tailBuf ? detectC2paMarkers(tailBuf, stat.size, tailOffset) : []),
  ];

  if (
    c2paFindings.length === 0 &&
    /urn:c2pa:|c2pa\.assertions|c2pa\.claim|c2pa\.actions|c2pa\.signature|c2pa\.ingredient|contentauth|adobe:c2pa/.test(
      combinedNorm
    )
  ) {
    c2paFindings.push({
      marker_type: "C2PA Claim URN / XMP String",
      uuid: null,
      byte_offset_hex: "metadata",
    });
  }

  const matchedGenerators = [];
  for (const rule of AI_GENERATOR_RULES) {
    if (rule.re.test(combinedNorm)) matchedGenerators.push(rule.label);
  }

  const encoderStamps = [];
  const lameMatch = combinedDeNull.match(/LAME\d+\.\d+(?:\.\d+)?[a-df-tv-z]?/i);
  if (lameMatch) encoderStamps.push(lameMatch[0].toUpperCase());
  const lavfMatch = combinedDeNull.match(/Lav[fc]\d+\.\d+(?:\.\d+)?/i);
  if (lavfMatch) encoderStamps.push(lavfMatch[0]);
  else if (/\bffmpeg\b/i.test(combinedDeNull)) encoderStamps.push("FFmpeg");

  for (const daw of DAW_RULES) {
    if (daw.re.test(combinedDeNull)) {
      encoderStamps.push(daw.label);
      break;
    }
  }

  const flagged = c2paFindings.length > 0 || matchedGenerators.length > 0;
  const elapsedMs = Math.max(1, Math.round(performance.now() - t0));

  return {
    tool: "inspect_audio_provenance",
    execution_mode: "100% local binary head/tail inspection ($0 cloud cost, 0 external API calls)",
    elapsed_ms: elapsedMs,
    file: {
      name: path.basename(absPath),
      path: absPath,
      size_bytes: stat.size,
      sha256,
    },
    container: {
      format: specs.container,
      is_lossless: specs.isLossless,
      sample_rate_hz: specs.sampleRate,
      channels: specs.channels,
      bit_depth: specs.bitDepth,
      duration_sec: specs.duration ? +specs.duration.toFixed(2) : null,
      mp3_bitrate_kbps: specs.nominalKbps || null,
      mp3_bitrate_mode: specs.bitrateMode || null,
      id3_version: specs.id3Version || null,
    },
    c2pa_content_credentials: {
      detected: c2paFindings.length > 0,
      jumbf_uuid_searched: C2PA_UUID_HEX,
      findings: c2paFindings,
    },
    ai_generator_signatures: {
      detected: matchedGenerators.length > 0,
      matched_generators: matchedGenerators,
      checked_vendors: AI_GENERATOR_RULES.map((r) => r.label),
    },
    encoder_and_daw_stamps: encoderStamps,
    verdict: flagged ? "FLAGGED" : "CLEAN",
    summary: flagged
      ? `FLAGGED: Found ${[
          ...(c2paFindings.length ? ["C2PA/JUMBF manifest"] : []),
          ...matchedGenerators,
        ].join(" + ")}${encoderStamps.length ? ` (Toolchain: ${encoderStamps.join(", ")})` : ""}.`
      : `CLEAN: Zero C2PA JUMBF boxes or AI generator vendor tags found in ${specs.container} headers${encoderStamps.length ? ` (Toolchain: ${encoderStamps.join(", ")})` : ""}.`,
    reference_urls: {
      web_inspector: "https://voxerase.com/tools/c2pa-metadata-inspector/",
      benchmarks_2026: "https://voxerase.com/research/2026-ai-audio-detection-benchmarks/",
    },
  };
}

// ---------------------------------------------------------------------------
// TOOL 2: check_acx_and_loudness(file_path)
// ---------------------------------------------------------------------------

function getKWeightingCoeffs(fs) {
  const db = 3.999843853973347, f0_1 = 1681.974450955533, Q_1 = 0.7071752369554196;
  const K1 = Math.tan((Math.PI * f0_1) / fs);
  const Vh = Math.pow(10, db / 20), Vb = Math.pow(Vh, 0.4996667741545416);
  const a0_1 = 1 + K1 / Q_1 + K1 * K1;
  const s1 = {
    b0: (Vh + (Vb * K1) / Q_1 + K1 * K1) / a0_1,
    b1: (2 * (K1 * K1 - Vh)) / a0_1,
    b2: (Vh - (Vb * K1) / Q_1 + K1 * K1) / a0_1,
    a1: (2 * (K1 * K1 - 1)) / a0_1,
    a2: (1 - K1 / Q_1 + K1 * K1) / a0_1,
  };
  const f0_2 = 38.13547087602444, Q_2 = 0.5003270373238773;
  const K2 = Math.tan((Math.PI * f0_2) / fs);
  const a0_2 = 1 + K2 / Q_2 + K2 * K2;
  const s2 = {
    b0: 1 / a0_2,
    b1: -2 / a0_2,
    b2: 1 / a0_2,
    a1: (2 * (K2 * K2 - 1)) / a0_2,
    a2: (1 - K2 / Q_2 + K2 * K2) / a0_2,
  };
  return { s1, s2 };
}

export function checkAcxAndLoudness(filePath) {
  const t0 = performance.now();
  const { absPath, stat } = assertReadableFile(filePath);
  const { headBuf, tailBuf } = readHeadAndTail(absPath, stat.size);
  const specs = parseContainerSpecs(headBuf, tailBuf, stat.size);
  const pcm = decodePcmFromFile(absPath, specs);

  if (!pcm) {
    return {
      tool: "check_acx_and_loudness",
      file: { name: path.basename(absPath), path: absPath, container: specs.container },
      pcm_decoded: false,
      container_framing_check: {
        sample_rate_hz: specs.sampleRate,
        channels: specs.channels,
        mp3_bitrate_kbps: specs.nominalKbps || null,
        mp3_bitrate_mode: specs.bitrateMode || null,
      },
      decoder_note:
        "Non-WAV compressed audio stream requires local `ffmpeg` on PATH (or FFMPEG_PATH env) for PCM loudness decoding, or inspect directly in-browser at https://voxerase.com/tools/acx-audio-checker/.",
    };
  }

  const { sampleRate: fs, channels, length } = pcm;
  const chCount = channels.length;
  const { s1, s2 } = getKWeightingCoeffs(fs);

  const hop = Math.max(1, Math.round(fs * 0.1));
  const numSubBlocks = Math.max(1, Math.floor(length / hop));
  const stride = numSubBlocks > 960 ? Math.ceil(numSubBlocks / 960) : 1;
  const subEnergies = new Float64Array(numSubBlocks);

  let totalSq = 0, totalCnt = 0, maxSample = 0;
  const win50 = Math.max(1, Math.round(fs * 0.05));
  const numWin50 = Math.max(1, Math.floor(length / win50));
  const win50Db = new Float32Array(numWin50);
  const winPeaks = new Float32Array(numWin50);

  for (let w = 0; w < numWin50; w++) {
    const start = w * win50, end = Math.min(length, start + win50);
    let sq = 0, wp = 0;
    const cnt = (end - start) * chCount;
    for (let c = 0; c < chCount; c++) {
      const ch = channels[c];
      for (let i = start; i < end; i++) {
        const x = ch[i];
        sq += x * x;
        const ax = x < 0 ? -x : x;
        if (ax > wp) wp = ax;
      }
    }
    if (wp > maxSample) maxSample = wp;
    winPeaks[w] = wp;
    totalSq += sq;
    totalCnt += cnt;
    const rms = cnt > 0 ? Math.sqrt(sq / cnt) : 0;
    win50Db[w] = rms > 1e-7 ? 20 * Math.log10(rms) : -120;
  }

  const samplePeakDbfs = maxSample > 1e-7 ? 20 * Math.log10(maxSample) : -100;
  const unweightedRmsDb = totalCnt > 0 && totalSq > 1e-16 ? 10 * Math.log10(totalSq / totalCnt) : -100;

  for (let c = 0; c < chCount; c++) {
    const ch = channels[c];
    let z1_1 = 0, z2_1 = 0, z1_2 = 0, z2_2 = 0;
    for (let sb = 0; sb < numSubBlocks; sb++) {
      if (stride > 1 && Math.floor(sb / 8) % stride !== 0) {
        z1_1 = z2_1 = z1_2 = z2_2 = 0;
        continue;
      }
      let kSq = 0;
      const start = sb * hop, end = start + hop;
      for (let i = start; i < end; i++) {
        const x = ch[i];
        const y1 = s1.b0 * x + z1_1;
        z1_1 = s1.b1 * x - s1.a1 * y1 + z2_1;
        z2_1 = s1.b2 * x - s1.a2 * y1;
        const y2 = s2.b0 * y1 + z1_2;
        z1_2 = s2.b1 * y1 - s2.a1 * y2 + z2_2;
        z2_2 = s2.b2 * y1 - s2.a2 * y2;
        kSq += y2 * y2;
      }
      subEnergies[sb] += kSq / hop;
    }
  }

  const blockPowers = [];
  if (numSubBlocks < 4) {
    let sum = 0;
    for (let i = 0; i < numSubBlocks; i++) sum += subEnergies[i];
    blockPowers.push(sum / numSubBlocks);
  } else {
    for (let sb = 0; sb <= numSubBlocks - 4; sb++) {
      if (stride > 1 && (Math.floor(sb / 8) % stride !== 0 || Math.floor((sb + 3) / 8) % stride !== 0)) continue;
      blockPowers.push(0.25 * (subEnergies[sb] + subEnergies[sb + 1] + subEnergies[sb + 2] + subEnergies[sb + 3]));
    }
  }

  const absGate = Math.pow(10, (-70 + 0.691) / 10);
  let absSum = 0, absCnt = 0;
  for (const p of blockPowers) if (p > absGate) { absSum += p; absCnt++; }
  let integratedLufs = -70;
  if (absCnt > 0) {
    const relGate = (absSum / absCnt) * 0.1;
    let relSum = 0, relCnt = 0;
    for (const p of blockPowers) if (p > relGate && p > absGate) { relSum += p; relCnt++; }
    if (relCnt > 0) integratedLufs = -0.691 + 10 * Math.log10(relSum / relCnt);
  }

  // 4x Catmull-Rom inter-sample True Peak
  let maxTp = maxSample;
  const cut = maxSample * 0.8;
  for (let w = 0; w < winPeaks.length; w++) {
    if (winPeaks[w] < cut) continue;
    const start = Math.max(1, w * win50), end = Math.min(length - 2, (w + 1) * win50);
    for (let c = 0; c < chCount; c++) {
      const ch = channels[c];
      for (let i = start; i < end; i++) {
        const y0 = ch[i - 1], y1 = ch[i], y2 = ch[i + 1], y3 = ch[i + 2];
        if (Math.max(Math.abs(y1), Math.abs(y2)) < maxTp * 0.8) continue;
        const c0 = y1, c1 = 0.5 * (y2 - y0), c2 = y0 - 2.5 * y1 + 2 * y2 - 0.5 * y3, c3 = 0.5 * (y3 - y0) + 1.5 * (y1 - y2);
        for (const t of [0.25, 0.5, 0.75]) {
          const ap = Math.abs(((c3 * t + c2) * t + c1) * t + c0);
          if (ap > maxTp) maxTp = ap;
        }
      }
    }
  }
  const truePeakDbtp = maxTp > 1e-7 ? 20 * Math.log10(maxTp) : -100;

  // <-80 dBFS OBS Noise-Gate chops & <-85 dBFS dead-zero vacuum cuts
  let firstActive = 0;
  while (firstActive < numWin50 && win50Db[firstActive] < -58) firstActive++;
  let lastActive = numWin50 - 1;
  while (lastActive > firstActive && win50Db[lastActive] < -58) lastActive--;

  let chopsBelow80 = 0, run80 = 0;
  let vacuumsBelow85 = 0, run85 = 0;
  let floorDb = unweightedRmsDb;

  if (lastActive > firstActive + 4) {
    const quiet = [];
    for (let w = firstActive; w <= lastActive; w++) {
      const db = win50Db[w];
      if (db < -40) quiet.push(db);
      if (db < -80.0) run80++;
      else { if (run80 >= 3) chopsBelow80++; run80 = 0; }
      if (db < -85.0) run85++;
      else { if (run85 >= 3) vacuumsBelow85++; run85 = 0; }
    }
    if (run80 >= 3) chopsBelow80++;
    if (run85 >= 3) vacuumsBelow85++;
    quiet.sort((a, b) => a - b);
    if (quiet.length > 0) floorDb = quiet[Math.floor(quiet.length * 0.1)];
  }

  const trueSr = specs.sampleRate || fs;
  const trueCh = specs.channels || pcm.numberOfChannels;

  // 6-Gate Audible ACX Check
  const gate1Rms = unweightedRmsDb >= -23.0 && unweightedRmsDb <= -18.0;
  const gate2Peak = truePeakDbtp <= -3.0;
  const gate3Floor = floorDb <= -60.0 && chopsBelow80 === 0;
  const gate4Sr = trueSr === 44100;
  const gate5Mp3Cbr =
    specs.container === "MP3" && specs.bitrateMode === "CBR" && (specs.nominalKbps || 0) >= 192;
  const gate6Channels = trueCh === 1 || trueCh === 2;
  const overallAcxPass = gate1Rms && gate2Peak && gate3Floor && gate4Sr && gate5Mp3Cbr && gate6Channels;

  // Streaming (-14 LUFS / -1.0 dBTP) Check
  const streamingPass = truePeakDbtp <= -1.0 && integratedLufs >= -18.5 && integratedLufs <= -10.5;
  const penaltyDb = integratedLufs > -14.0 ? +(integratedLufs + 14.0).toFixed(2) : 0;

  const elapsedMs = Math.max(1, Math.round(performance.now() - t0));

  return {
    tool: "check_acx_and_loudness",
    execution_mode: `100% local DSP via ${pcm.decoder} ($0 cloud cost)`,
    elapsed_ms: elapsedMs,
    file: {
      name: path.basename(absPath),
      path: absPath,
      container: specs.container,
      sample_rate_hz: trueSr,
      channels: trueCh,
      duration_sec: +(specs.duration || pcm.duration).toFixed(2),
    },
    loudness_metrics: {
      integrated_lufs: +integratedLufs.toFixed(2),
      true_peak_dbtp: +truePeakDbtp.toFixed(2),
      sample_peak_dbfs: +samplePeakDbfs.toFixed(2),
      unweighted_rms_db: +unweightedRmsDb.toFixed(2),
      interior_noise_floor_dbfs: +floorDb.toFixed(2),
    },
    obs_noise_gate_and_silence: {
      flagged: chopsBelow80 > 0,
      chops_below_minus80_dbfs: chopsBelow80,
      dead_zero_vacuums_below_minus85_dbfs: vacuumsBelow85,
      detail:
        chopsBelow80 > 0
          ? `FLAGGED: ${chopsBelow80} unnatural noise-gate/TTS silence cut(s) < -80 dBFS (${vacuumsBelow85} dead-zero < -85 dBFS).`
          : `PASS: Natural room floor (${floorDb.toFixed(1)} dBFS) with 0 harsh <-80 dBFS OBS noise-gate chops.`,
    },
    streaming_compliance: {
      pass: streamingPass,
      reference_standard: "Spotify / YouTube (-14.0 LUFS, <= -1.0 dBTP)",
      estimated_streaming_gain_reduction_db: penaltyDb,
      detail: streamingPass
        ? `PASS: ${integratedLufs.toFixed(1)} LUFS and ${truePeakDbtp.toFixed(1)} dBTP within streaming broadcast tolerance.`
        : `FLAGGED: ${integratedLufs.toFixed(1)} LUFS / ${truePeakDbtp.toFixed(1)} dBTP exceeds -1.0 dBTP true-peak ceiling or -14 LUFS window.`,
    },
    audible_acx_6_gates: {
      overall_acx_pass: overallAcxPass,
      gate_1_rms_minus23_to_minus18_db: {
        pass: gate1Rms,
        measured_db: +unweightedRmsDb.toFixed(2),
        target: "-23.0 to -18.0 dB unweighted RMS",
      },
      gate_2_peak_lte_minus3_dbtp: {
        pass: gate2Peak,
        measured_dbtp: +truePeakDbtp.toFixed(2),
        target: "<= -3.0 dBTP",
      },
      gate_3_noise_floor_lte_minus60_dbfs_no_gate_chops: {
        pass: gate3Floor,
        measured_floor_dbfs: +floorDb.toFixed(2),
        obs_gate_chops_below_minus80_dbfs: chopsBelow80,
        target: "<= -60.0 dBFS natural room tone (0 cuts < -80 dBFS)",
      },
      gate_4_sample_rate_44100_hz: {
        pass: gate4Sr,
        measured_hz: trueSr,
        target: "44100 Hz",
      },
      gate_5_mp3_cbr_gte_192_kbps: {
        pass: gate5Mp3Cbr,
        measured:
          specs.container === "MP3"
            ? `${specs.nominalKbps} kbps ${specs.bitrateMode}`
            : `${specs.container} (must export >= 192 kbps CBR MP3 for final ACX upload)`,
        target: ">= 192 kbps Constant Bitrate (CBR) MP3",
      },
      gate_6_channel_layout: {
        pass: gate6Channels,
        measured_channels: trueCh,
        target: "Mono (recommended) or Stereo",
      },
    },
    reference_urls: {
      lufs_meter: "https://voxerase.com/tools/lufs-loudness-meter/",
      acx_checker: "https://voxerase.com/tools/acx-audio-checker/",
      silence_gate_checker: "https://voxerase.com/tools/silence-and-gate-checker/",
    },
  };
}

// ---------------------------------------------------------------------------
// TOOL 3: check_nyquist_shelf(file_path)
// ---------------------------------------------------------------------------

const FFT_SIZE = 2048;
const HANN = new Float32Array(FFT_SIZE);
for (let i = 0; i < FFT_SIZE; i++) {
  HANN[i] = 0.5 * (1 - Math.cos((2 * Math.PI * i) / (FFT_SIZE - 1)));
}

function fftInPlace(re, im) {
  const n = re.length;
  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1;
    for (; j & bit; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) {
      const tr = re[i]; re[i] = re[j]; re[j] = tr;
      const ti = im[i]; im[i] = im[j]; im[j] = ti;
    }
  }
  for (let len = 2; len <= n; len <<= 1) {
    const ang = (-2 * Math.PI) / len;
    const wlenRe = Math.cos(ang), wlenIm = Math.sin(ang);
    for (let i = 0; i < n; i += len) {
      let wRe = 1, wIm = 0;
      const half = len >> 1;
      for (let j = 0; j < half; j++) {
        const uRe = re[i + j], uIm = im[i + j];
        const vRe = re[i + j + half] * wRe - im[i + j + half] * wIm;
        const vIm = re[i + j + half] * wIm + im[i + j + half] * wRe;
        re[i + j] = uRe + vRe; im[i + j] = uIm + vIm;
        re[i + j + half] = uRe - vRe; im[i + j + half] = uIm - vIm;
        const nr = wRe * wlenRe - wIm * wlenIm;
        wIm = wRe * wlenIm + wIm * wlenRe;
        wRe = nr;
      }
    }
  }
}

export function checkNyquistShelf(filePath) {
  const t0 = performance.now();
  const { absPath, stat } = assertReadableFile(filePath);
  const { headBuf, tailBuf } = readHeadAndTail(absPath, stat.size);
  const specs = parseContainerSpecs(headBuf, tailBuf, stat.size);
  const pcm = decodePcmFromFile(absPath, specs);

  if (!pcm) {
    const nyq = specs.sampleRate ? +(specs.sampleRate / 2000).toFixed(2) : null;
    return {
      tool: "check_nyquist_shelf",
      file: { name: path.basename(absPath), path: absPath, container: specs.container },
      pcm_decoded: false,
      declared_sample_rate_hz: specs.sampleRate,
      declared_nyquist_khz: nyq,
      low_sample_rate_ceiling_detected: nyq !== null && nyq <= 16.2,
      decoder_note:
        "Install `ffmpeg` on PATH (or set FFMPEG_PATH) for compressed FFT Fake-FLAC analysis, or drop the file into https://voxerase.com/tools/audio-spectrogram-analyzer/.",
    };
  }

  const fsRate = pcm.sampleRate;
  const trueSr = specs.sampleRate || fsRate;
  const nyquistHz = Math.min(fsRate, trueSr) / 2;
  const nyquistKhz = +(nyquistHz / 1000).toFixed(2);

  const ch0 = pcm.channels[0];
  const ch1 = pcm.channels.length > 1 ? pcm.channels[1] : null;
  const maxFrames = Math.floor((pcm.length - FFT_SIZE) / FFT_SIZE);
  const bins = FFT_SIZE >> 1;
  const avgMagSq = new Float64Array(bins);
  let activeCount = 0;

  if (maxFrames >= 1) {
    const step = Math.max(1, Math.floor(maxFrames / 56));
    const re = new Float64Array(FFT_SIZE);
    const im = new Float64Array(FFT_SIZE);
    for (let f = 0; f < maxFrames && activeCount < 56; f += step) {
      const off = f * FFT_SIZE;
      let energy = 0;
      for (let i = 0; i < FFT_SIZE; i += 4) {
        const s = ch1 ? 0.5 * (ch0[off + i] + ch1[off + i]) : ch0[off + i];
        energy += s * s;
      }
      if (energy / (FFT_SIZE / 4) < 1e-6) continue;
      for (let i = 0; i < FFT_SIZE; i++) {
        const s = ch1 ? 0.5 * (ch0[off + i] + ch1[off + i]) : ch0[off + i];
        re[i] = s * HANN[i];
        im[i] = 0;
      }
      fftInPlace(re, im);
      for (let b = 1; b < bins; b++) avgMagSq[b] += re[b] * re[b] + im[b] * im[b];
      activeCount++;
    }
  }

  const binHz = fsRate / FFT_SIZE;
  const bandDb = (fLow, fHigh) => {
    if (activeCount === 0 || fHigh <= fLow || fLow >= nyquistHz) return -120;
    const b0 = Math.max(1, Math.round(fLow / binHz));
    const b1 = Math.min(bins - 1, Math.round(Math.min(fHigh, nyquistHz - binHz) / binHz));
    if (b1 <= b0) return -120;
    let sum = 0;
    for (let b = b0; b <= b1; b++) sum += avgMagSq[b] / activeCount;
    const mean = sum / (b1 - b0 + 1) / (FFT_SIZE * FFT_SIZE);
    return mean > 1e-16 ? +(10 * Math.log10(mean)).toFixed(2) : -120;
  };

  const dbPresence = bandDb(2500, 7500);
  const dbPre12 = bandDb(8500, 11400);
  const db12to15 = bandDb(12600, 15400);
  const dbPre16 = bandDb(13200, 15600);
  const db16to20 = bandDb(16600, 20200);
  const db20to22 = bandDb(20200, 22000);

  // Estimate effective upper -42 dB relative bandwidth cutoff
  let effectiveCutoffKhz = nyquistKhz;
  if (activeCount > 0 && dbPresence > -90) {
    const floorThresh = Math.min(-92, dbPresence - 42);
    for (let b = bins - 2; b >= 8; b--) {
      const val =
        avgMagSq[b] > 0
          ? 10 * Math.log10(avgMagSq[b] / activeCount / (FFT_SIZE * FFT_SIZE))
          : -120;
      if (val > floorThresh) {
        effectiveCutoffKhz = +((b * binHz) / 1000).toFixed(2);
        break;
      }
    }
  }

  let shelfDetected = false;
  let shelfKhz = null;
  let cliffDropDb = 0;
  let shelfReason = `Full-band high-frequency extension verified (${effectiveCutoffKhz} kHz effective ceiling).`;

  if (nyquistHz <= 16200) {
    shelfDetected = true;
    shelfKhz = nyquistKhz;
    shelfReason = `Low container sample rate (${trueSr} Hz) imposes hard ${nyquistKhz} kHz Nyquist ceiling.`;
  } else if (activeCount > 0) {
    const drop12 = +(dbPre12 - db12to15).toFixed(2);
    const drop16 = +(dbPre16 - db16to20).toFixed(2);
    if (dbPresence > -82 && dbPre12 > -90 && drop12 >= 24 && dbPresence - db12to15 >= 34) {
      shelfDetected = true;
      shelfKhz = 12.0;
      cliffDropDb = drop12;
      shelfReason = `12.0 kHz AI vocoder / low-SR TTS brickwall shelf detected (-${drop12} dB cliff above 12 kHz).`;
    } else if (dbPresence > -82 && dbPre16 > -92 && drop16 >= 22 && dbPresence - db16to20 >= 34) {
      shelfDetected = true;
      shelfKhz = 16.0;
      cliffDropDb = drop16;
      shelfReason = `16.0 kHz brickwall spectral shelf detected (-${drop16} dB cliff above 16 kHz; typical of 128 kbps MP3/Opus transcode or AI music generator).`;
    }
  }

  const fakeLosslessSuspected = Boolean(specs.isLossless && trueSr >= 44100 && shelfDetected);
  const elapsedMs = Math.max(1, Math.round(performance.now() - t0));

  return {
    tool: "check_nyquist_shelf",
    execution_mode: `100% local 2048-pt Hann FFT via ${pcm.decoder} ($0 cloud cost)`,
    elapsed_ms: elapsedMs,
    file: {
      name: path.basename(absPath),
      path: absPath,
      container: specs.container,
      is_lossless_container: specs.isLossless,
      declared_sample_rate_hz: trueSr,
      declared_nyquist_khz: nyquistKhz,
    },
    subband_energy_dbfs: {
      presence_2_5_to_7_5_khz: dbPresence,
      pre12_8_5_to_11_4_khz: dbPre12,
      band_12_6_to_15_4_khz: db12to15,
      pre16_13_2_to_15_6_khz: dbPre16,
      air_16_6_to_20_2_khz: db16to20,
      ultra_20_2_to_22_0_khz: db20to22,
    },
    ai_spectral_shelf: {
      detected: shelfDetected,
      shelf_cutoff_khz: shelfKhz,
      cliff_drop_db: cliffDropDb,
      estimated_effective_bandwidth_khz: effectiveCutoffKhz,
      detail: shelfReason,
    },
    fake_flac_or_upsample_audit: {
      is_lossless_container: specs.isLossless,
      fake_lossless_suspected: fakeLosslessSuspected,
      verdict: fakeLosslessSuspected
        ? "FAKE_LOSSLESS_OR_AI_UPSAMPLE_FLAGGED"
        : specs.isLossless
          ? "AUTHENTIC_FULL_BAND_LOSSLESS"
          : "LOSSY_CONTAINER",
      detail: fakeLosslessSuspected
        ? `FLAGGED: File is packaged as lossless ${specs.container} (${trueSr} Hz), yet acoustic energy cuts off sharply at ${shelfKhz} kHz (-${cliffDropDb} dB cliff) — indicating an upsampled lossy transcode or AI vocoder output.`
        : specs.isLossless
          ? `PASS: Lossless ${specs.container} (${trueSr} Hz) carries authentic high-frequency energy up to ${effectiveCutoffKhz} kHz.`
          : `Lossy ${specs.container} container inspected (effective bandwidth: ${effectiveCutoffKhz} kHz).`,
    },
    reference_urls: {
      spectrogram_analyzer: "https://voxerase.com/tools/audio-spectrogram-analyzer/",
      benchmarks_2026: "https://voxerase.com/research/2026-ai-audio-detection-benchmarks/",
    },
  };
}
