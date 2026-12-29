// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! WASM browser export surface for the CadenceVox/CadenceVis codecs (#11/#32).
//!
//! Compiled to `wasm32-freestanding` (via `zig build wasm`), this exposes the
//! pure-integer codecs to an in-page client: the JS side allocates buffers in
//! the module's linear memory, fills inputs, calls an export, and reads outputs.
//! Each call is frame-oriented and self-contained (codec state resets per frame),
//! matching the "independently decodable frame" design, so there is no shared
//! mutable state to manage across the FFI boundary.
//!
//! Return convention: `*_len` helpers return the buffer size to allocate; encode/
//! decode return bytes/samples written, or -1 on error (CadenceVis, which validates).
const adpcm = @import("cadencevox_adpcm");
const cadencevis = @import("cadencevis_delta");
const dsp = @import("cadence_dsp");

const jitter_capacity: usize = 32;
const jitter_max_payload: usize = 1536;
var jitter_ring: dsp.JitterRing(jitter_capacity, jitter_max_payload) = .{};

// --- CadenceVox (audio) ---------------------------------------------------------

export fn cadencevox_encoded_len(samples: u32) u32 {
    return @intCast(adpcm.encodedLen(samples));
}

export fn cadencevox_encode_frame(pcm: [*]const i16, samples: u32, out: [*]u8) u32 {
    var st = adpcm.State{};
    const n = adpcm.encodedLen(samples);
    return @intCast(adpcm.encode(&st, pcm[0..samples], out[0..n]));
}

export fn cadencevox_decode_frame(coded: [*]const u8, samples: u32, out: [*]i16) u32 {
    var st = adpcm.State{};
    const n = adpcm.encodedLen(samples);
    return @intCast(adpcm.decode(&st, coded[0..n], samples, out[0..samples]));
}

// --- CadenceVis (video) ---------------------------------------------------------

export fn cadencevis_worst_case_len(frame_len: u32) u32 {
    return @intCast(cadencevis.worstCaseLen(frame_len));
}

export fn cadencevis_encode_intra(frame: [*]const u8, len: u32, out: [*]u8) i32 {
    const n = cadencevis.encodeIntra(frame[0..len], out[0..cadencevis.worstCaseLen(len)]) catch return -1;
    return @intCast(n);
}

export fn cadencevis_decode_intra(coded: [*]const u8, coded_len: u32, out: [*]u8, out_len: u32) i32 {
    const n = cadencevis.decodeIntra(coded[0..coded_len], out[0..out_len]) catch return -1;
    return @intCast(n);
}

export fn cadencevis_encode_inter(prev: [*]const u8, frame: [*]const u8, len: u32, out: [*]u8) i32 {
    const n = cadencevis.encodeInter(prev[0..len], frame[0..len], out[0..cadencevis.worstCaseLen(len)]) catch return -1;
    return @intCast(n);
}

export fn cadencevis_decode_inter(prev: [*]const u8, coded: [*]const u8, coded_len: u32, len: u32, out: [*]u8) i32 {
    const n = cadencevis.decodeInter(prev[0..len], coded[0..coded_len], out[0..len]) catch return -1;
    return @intCast(n);
}

// --- Browser DSP (VAD, PLC, Jitter Ring, Frame MAC) ----------------------------

export fn cadence_vad_mean_abs(pcm: [*]const i16, samples: u32) u16 {
    return dsp.vadMeanAbs(pcm[0..samples]);
}

export fn cadence_vad_active(pcm: [*]const i16, samples: u32, threshold: u16) u32 {
    return @intFromBool(dsp.vadActive(pcm[0..samples], threshold));
}

export fn cadence_plc_conceal(prev: [*]const i16, prev_len: u32, out: [*]i16, out_len: u32, decay_num: u16, decay_den: u16) u32 {
    return @intCast(dsp.plcConceal(prev[0..prev_len], out[0..out_len], decay_num, decay_den));
}

export fn cadence_jitter_reset(start_seq: u32) void {
    jitter_ring.reset(start_seq);
}

export fn cadence_jitter_push(seq: u32, payload: [*]const u8, len: u32) i32 {
    return if (jitter_ring.push(seq, payload[0..len])) 0 else -1;
}

export fn cadence_jitter_pop(out: [*]u8, out_cap: u32) i32 {
    const n = jitter_ring.popNext(out[0..out_cap]) orelse return -1;
    return @intCast(n);
}

export fn cadence_jitter_buffered() u32 {
    return @intCast(jitter_ring.buffered());
}

export fn cadence_frame_mac_tag(key: [*]const u8, header: [*]const u8, header_len: u32, payload: [*]const u8, payload_len: u32, out_tag: [*]u8) void {
    const tag = dsp.frameMacTag(key[0..32], header[0..header_len], payload[0..payload_len]);
    @memcpy(out_tag[0..dsp.mac_tag_len], &tag);
}

export fn cadence_frame_mac_verify(key: [*]const u8, header: [*]const u8, header_len: u32, payload: [*]const u8, payload_len: u32, tag: [*]const u8) u32 {
    return @intFromBool(dsp.frameMacVerify(key[0..32], header[0..header_len], payload[0..payload_len], tag[0..dsp.mac_tag_len]));
}
