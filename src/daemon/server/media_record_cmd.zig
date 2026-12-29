// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Media-recorder lifecycle helpers extracted from `src/daemon/server.zig`.
//!
//! All methods take `self: anytype` (`*LinuxServer`) so `LinuxServer` keeps
//! thin forwarding methods with zero external caller or test changes.

const std = @import("std");
const platform = @import("../../substrate/platform.zig");
const media_record = @import("../media_record.zig");
const native_media_link = @import("../native_media_link.zig");
const server_mod = @import("../server.zig");

pub const max_active_media_recorders: usize = 64;

fn mediaRecordIo(self: anytype) ?std.Io {
    return self.config.crypto_io;
}

fn openMediaRecordingDir(self: anytype, io: std.Io) !std.Io.Dir {
    const path = self.config.media_recording_dir orelse return error.RecordingUnavailable;
    if (path.len == 0) return error.RecordingUnavailable;
    const base = std.fs.path.basename(path);
    if (base.len == 0) return error.RecordingUnavailable;
    if (std.fs.path.dirname(path)) |parent_path| {
        var parent = try std.Io.Dir.cwd().openDir(io, parent_path, .{});
        defer parent.close(io);
        return media_record.ensurePrivateDir(parent, io, base);
    }
    return media_record.ensurePrivateDir(std.Io.Dir.cwd(), io, base);
}

/// Delete owned journal segments/manifests older than the retention window.
/// Runs once per boot on the first recorder start; foreign files are untouched.
fn sweepMediaRecordingRetention(self: anytype, io: std.Io, dir: std.Io.Dir) void {
    if (self.media_recording_retention_swept) return;
    self.media_recording_retention_swept = true;
    const days = self.config.media_recording_retention_days;
    if (days == 0) return;
    const cutoff_sec = @divTrunc(platform.realtimeMillis(), 1000) - @as(i64, @intCast(days)) * 86_400;
    var iterable = dir.openDir(io, ".", .{ .iterate = true }) catch return;
    defer iterable.close(io);
    var it = iterable.iterate();
    while (it.next(io) catch return) |entry| {
        if (entry.kind != .file) continue;
        const owned = media_record.isOwnedSegmentName(entry.name) or
            (std.mem.startsWith(u8, entry.name, "rec-") and std.mem.endsWith(u8, entry.name, ".manifest.json"));
        if (!owned) continue;
        const stat = dir.statFile(io, entry.name, .{}) catch continue;
        if (stat.mtime.toSeconds() < cutoff_sec) dir.deleteFile(io, entry.name) catch {};
    }
}

pub fn startMediaRecorder(self: anytype, channel: []const u8) bool {
    if (!self.config.media_recording_enabled) return false;
    const io = mediaRecordIo(self) orelse return false;
    server_mod.lockSpin(&self.media_recorder_mu);
    defer self.media_recorder_mu.unlock();
    if (self.media_recorders.contains(channel)) return true;
    if (self.media_recorders.count() >= max_active_media_recorders) return false;
    var dir = openMediaRecordingDir(self, io) catch return false;
    sweepMediaRecordingRetention(self, io, dir);
    const active = self.allocator.create(server_mod.ActiveMediaRecorder) catch {
        dir.close(io);
        return false;
    };
    const key = self.allocator.dupe(u8, channel) catch {
        self.allocator.destroy(active);
        dir.close(io);
        return false;
    };
    var queue = media_record.Queue.init(self.allocator, 512, 8 * 1024 * 1024, 1024 * 1024) catch {
        self.allocator.free(key);
        self.allocator.destroy(active);
        dir.close(io);
        return false;
    };
    const writer = media_record.Writer.create(self.allocator, io, dir, .{
        .config = .{
            .max_segment_bytes = @min(64 * 1024 * 1024, self.config.media_recording_max_total_bytes),
            .max_tracks = media_record.max_tracks_hard,
            .max_total_bytes = self.config.media_recording_max_total_bytes,
            .max_duration_us = @intCast(@min(self.config.media_recording_max_duration_secs, std.math.maxInt(i64) / 1_000_000) * 1_000_000),
        },
        .created_unix_ms = platform.realtimeMillis(),
    }) catch {
        queue.deinit();
        self.allocator.free(key);
        self.allocator.destroy(active);
        dir.close(io);
        return false;
    };
    active.* = .{ .writer = writer, .queue = queue, .dir = dir, .channel = key, .started_ms = self.nowMs() };
    self.media_recorders.put(self.allocator, key, active) catch {
        active.writer.abort();
        active.queue.deinit();
        active.dir.close(io);
        self.allocator.free(key);
        self.allocator.destroy(active);
        return false;
    };
    active.next = self.media_recorder_head;
    self.media_recorder_head = active;
    return true;
}

fn finalizeActiveMediaRecorder(self: anytype, active: *server_mod.ActiveMediaRecorder) bool {
    const io = active.writer.io;
    active.queue.close();
    if (active.final_manifest == null) {
        _ = active.writer.drainQueue(&active.queue, std.math.maxInt(usize)) catch |err| blk: {
            if (err == error.OutOfMemory or active.writer.pending_manifest != null) return false;
            break :blk 0;
        };
        if (active.writer.track_count == 0) {
            active.writer.abort();
        } else {
            active.final_manifest = active.writer.finalize() catch |err| blk: {
                if (err == error.OutOfMemory or active.writer.pending_manifest != null or active.writer.final_manifest != null) return false;
                break :blk null;
            };
        }
    }
    if (active.final_manifest) |*manifest| {
        media_record.writeManifestFile(self.allocator, io, active.dir, manifest) catch return false;
        active.final_manifest = null;
    }
    active.writer.deinit();
    active.queue.deinit();
    active.dir.close(io);
    return true;
}

pub fn stopMediaRecorder(self: anytype, channel: []const u8) bool {
    server_mod.lockSpin(&self.media_recorder_mu);
    defer self.media_recorder_mu.unlock();
    const kv = self.media_recorders.fetchRemove(channel) orelse return false;
    kv.value.retired = true;
    return true;
}

pub fn reapRetiredMediaRecorders(self: anytype) void {
    var batch: ?*server_mod.ActiveMediaRecorder = null;
    server_mod.lockSpin(&self.media_recorder_mu);
    var slot = &self.media_recorder_head;
    while (slot.*) |active| {
        if (active.retired) {
            slot.* = active.next;
            active.next = batch;
            batch = active;
        } else slot = &active.next;
    }
    self.media_recorder_mu.unlock();
    while (batch) |active| {
        batch = active.next;
        if (finalizeActiveMediaRecorder(self, active)) {
            self.allocator.free(active.channel);
            self.allocator.destroy(active);
        } else {
            server_mod.lockSpin(&self.media_recorder_mu);
            active.next = self.media_recorder_head;
            self.media_recorder_head = active;
            self.media_recorder_mu.unlock();
        }
    }
}

pub fn finalizeAllMediaRecorders(self: anytype) void {
    server_mod.lockSpin(&self.media_recorder_mu);
    var cursor = self.media_recorder_head;
    while (cursor) |active| : (cursor = active.next) active.retired = true;
    self.media_recorders.deinit(self.allocator);
    self.media_recorders = .empty;
    self.media_recorder_mu.unlock();
    reapRetiredMediaRecorders(self);
    while (self.media_recorder_head) |active| {
        self.media_recorder_head = active.next;
        const io = active.writer.io;
        active.writer.deinit();
        active.queue.deinit();
        active.dir.close(io);
        self.allocator.free(active.channel);
        self.allocator.destroy(active);
    }
}

pub fn recordMediaPacket(
    self: anytype,
    channel: []const u8,
    participant: []const u8,
    kind: media_record.TrackKind,
    codec: []const u8,
    clock_rate: u32,
    width: u32,
    height: u32,
    pts_us: i64,
    duration_us: u32,
    keyframe: bool,
    payload: []const u8,
) void {
    if (payload.len == 0 or pts_us < 0) return;
    if (!self.media_recorder_mu.tryLock()) return;
    defer self.media_recorder_mu.unlock();
    const active = self.media_recorders.get(channel) orelse return;
    var key_buf: [256]u8 = undefined;
    const key_text = std.fmt.bufPrint(&key_buf, "{s}\x00{d}\x00{s}", .{ participant, @backingInt(kind), codec }) catch return;
    const key = std.hash.Wyhash.hash(0x4f4e5958, key_text);
    var track_id: u16 = 0;
    var track_slot: usize = 0;
    for (active.track_keys[0..active.track_count], 0..) |existing, i| {
        if (existing == key) {
            track_id = active.track_ids[i];
            track_slot = i;
            break;
        }
    }
    const new_track = track_id == 0;
    var track: media_record.Track = undefined;
    if (new_track) {
        if (active.track_count >= active.track_keys.len) return;
        const candidate: u16 = @intCast(active.track_count + 1);
        track = media_record.Track.init(candidate, kind, codec, clock_rate) catch return;
        if (kind == .video or kind == .screen) {
            track = track.withDimensions(if (width == 0) 16 else width, if (height == 0) 16 else height) catch return;
        }
        track_slot = active.track_count;
        track_id = candidate;
    } else track = active.tracks[track_slot];
    const elapsed_ms = @max(@as(i64, 0), self.nowMs() - active.started_ms);
    const relative_us = @min(elapsed_ms, @divTrunc(std.math.maxInt(i64), 1000)) * 1000;
    const clamped_pts = @max(relative_us, active.track_last_pts[track_slot]);
    const outcome = active.queue.tryPushTrack(track, .{
        .track_id = track_id,
        .pts_us = clamped_pts,
        .duration_us = duration_us,
        .keyframe = keyframe,
        .payload = payload,
    });
    if (outcome == .queued) {
        if (new_track) {
            active.track_keys[track_slot] = key;
            active.track_ids[track_slot] = track_id;
            active.tracks[track_slot] = track;
            active.track_count += 1;
        }
        active.track_last_pts[track_slot] = clamped_pts;
    }
}

pub fn mediaRecordTap(ctx: *anyopaque, event: native_media_link.TapEvent) void {
    const self: *server_mod.LinuxServer = @ptrCast(@alignCast(ctx));
    if (event.channel.len == 0 or event.participant.len == 0 or event.payload.len == 0) return;
    const kind: media_record.TrackKind = switch (event.kind) {
        .voice => .audio,
        .video => .video,
        .screen => .screen,
        .unknown => return,
    };
    const codec: []const u8 = switch (event.codec) {
        .cadencevox => "cadencevox",
        .cadencevis => "cadencevis",
        .opus => "opus",
        .vp8 => "vp8",
        .raw => "raw",
        .unknown => return,
    };
    const clock_rate: u32 = switch (event.codec) {
        .cadencevox, .opus => 48000,
        else => 90000,
    };
    const ts = event.timestamp orelse return;
    const pts_us: i64 = @intCast(@min(@as(u128, ts) * 1_000_000 / clock_rate, @as(u128, std.math.maxInt(i64))));
    const keyframe = event.keyframe orelse (event.transport == .webrtc_rtp);
    var width: u32 = event.width;
    var height: u32 = event.height;
    if (event.codec == .vp8 and (width == 0 or height == 0)) {
        if (native_media_link.probeVp8KeyframeDimensions(event.payload, event.transport == .webrtc_rtp)) |dims| {
            width = dims.width;
            height = dims.height;
        }
    }
    recordMediaPacket(self, event.channel, event.participant, kind, codec, clock_rate, width, height, pts_us, 0, keyframe, event.payload);
}

pub fn drainMediaRecorders(self: anytype) void {
    if (!self.isMaintenanceReactor()) return;
    server_mod.lockSpin(&self.media_recorder_mu);
    var cursor = self.media_recorder_head;
    self.media_recorder_mu.unlock();
    const now = self.nowMs();
    const max_ms: i64 = @intCast(@min(self.config.media_recording_max_duration_secs, std.math.maxInt(i64) / 1000) * 1000);
    while (cursor) |active| {
        server_mod.lockSpin(&self.media_recorder_mu);
        cursor = active.next;
        const retired = active.retired;
        self.media_recorder_mu.unlock();
        if (retired) continue;
        var terminal = false;
        _ = active.writer.drainQueue(&active.queue, 256) catch |err| blk: {
            terminal = err != error.OutOfMemory;
            break :blk 0;
        };
        if (!terminal and !active.queue.isClosed() and !(max_ms > 0 and now - active.started_ms >= max_ms)) continue;
        server_mod.lockSpin(&self.media_recorder_mu);
        const still_active = !active.retired;
        if (still_active) {
            _ = self.media_recorders.remove(active.channel);
            active.retired = true;
        }
        self.media_recorder_mu.unlock();
        if (still_active and self.media_rooms.stopRecording(active.channel))
            self.broadcastMediaEvent(active.channel, "RECORD", self.serverName(), "stopped") catch {};
    }
    reapRetiredMediaRecorders(self);
}
