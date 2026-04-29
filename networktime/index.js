"use strict";

/**
 * Minimal NTP server (Node.js built-in modules only)
 * - Listens UDP/123
 * - Replies as NTP Server (mode 4)
 * - Uses system time as reference (NOT disciplined)
 *
 * Run (Linux):
 *   sudo node server.js
 *
 * Test (Linux):
 *   ntpdate -q <server_ip>
 *   chronyc sources -v
 *
 * Test (Windows):
 *   w32tm /stripchart /computer:<server_ip> /dataonly /samples:5
 */

const dgram = require("dgram");

// NTP constants
const NTP_PORT = 123;
const NTP_EPOCH_MS = Date.UTC(1900, 0, 1, 0, 0, 0, 0); // 1900-01-01T00:00:00Z
const UNIX_EPOCH_MS = Date.UTC(1970, 0, 1, 0, 0, 0, 0);
const SECONDS_BETWEEN_1900_AND_1970 = (UNIX_EPOCH_MS - NTP_EPOCH_MS) / 1000; // 2208988800

function nowNtpTimestamp() {
  // Returns { seconds: uint32, fraction: uint32 } in NTP era 0
  const nowMs = Date.now(); // Unix ms
  const unixSeconds = Math.floor(nowMs / 1000);
  const msRemainder = nowMs - unixSeconds * 1000;

  const ntpSeconds = (unixSeconds + SECONDS_BETWEEN_1900_AND_1970) >>> 0;

  // fraction = fractional part of second scaled to 2^32
  // fraction = (ms / 1000) * 2^32
  const fraction = Math.floor((msRemainder / 1000) * 2 ** 32) >>> 0;

  return { seconds: ntpSeconds, fraction };
}

function writeUint32BE(buf, offset, v) {
  buf.writeUInt32BE(v >>> 0, offset);
}

function readUint32BE(buf, offset) {
  return buf.readUInt32BE(offset) >>> 0;
}

function writeTimestamp(buf, offset, ts) {
  writeUint32BE(buf, offset, ts.seconds);
  writeUint32BE(buf, offset + 4, ts.fraction);
}

function readTimestamp(buf, offset) {
  return {
    seconds: readUint32BE(buf, offset),
    fraction: readUint32BE(buf, offset + 4),
  };
}

/**
 * NTP header (48 bytes)
 * 0: LI(2) VN(3) Mode(3)
 * 1: Stratum
 * 2: Poll
 * 3: Precision (signed int8)
 * 4-7: Root Delay (16.16 fixed)
 * 8-11: Root Dispersion (16.16 fixed)
 * 12-15: Reference ID
 * 16-23: Reference Timestamp
 * 24-31: Origin Timestamp (from client's Transmit Timestamp)
 * 32-39: Receive Timestamp (server receive time)
 * 40-47: Transmit Timestamp (server transmit time)
 */

function fixed1616(secondsFloat) {
  // Convert seconds (float) to 16.16 fixed-point
  const v = Math.floor(secondsFloat * 65536);
  return v >>> 0;
}

// Basic anti-abuse: per-IP token bucket (very simple)
const buckets = new Map();
function allow(ip) {
  const now = Date.now();
  const key = ip;
  const b = buckets.get(key) || { tokens: 20, last: now }; // burst 20
  const elapsed = (now - b.last) / 1000;
  b.last = now;
  b.tokens = Math.min(20, b.tokens + elapsed * 10); // refill 10 tokens/sec
  if (b.tokens < 1) {
    buckets.set(key, b);
    return false;
  }
  b.tokens -= 1;
  buckets.set(key, b);
  return true;
}

const server = dgram.createSocket("udp4");

server.on("message", (msg, rinfo) => {
  try {
    if (!allow(rinfo.address)) return;

    // NTP client request should be >= 48 bytes; if shorter, ignore.
    if (!Buffer.isBuffer(msg) || msg.length < 48) return;

    const li_vn_mode = msg.readUInt8(0);
    const mode = li_vn_mode & 0x07;
    const vn = (li_vn_mode >> 3) & 0x07;

    // Only respond to client mode (3) typically; ignore others
    if (mode !== 3) return;

    // Client transmit timestamp (t1) is at offset 40
    const clientTransmit = readTimestamp(msg, 40);

    // Record server receive time (t2)
    const serverReceive = nowNtpTimestamp();

    // Build response (48 bytes)
    const resp = Buffer.alloc(48);

    // LI=0 (no warning), VN = client's VN (or clamp), Mode=4 (server)
    const respVN = Math.max(3, Math.min(4, vn || 4)); // keep 3-4 range
    const LI = 0;
    const MODE_SERVER = 4;
    resp.writeUInt8(((LI & 0x03) << 6) | ((respVN & 0x07) << 3) | (MODE_SERVER & 0x07), 0);

    // Stratum: 2 (means synced to some upstream). If you are not synced, set 16 (unsynchronized).
    resp.writeUInt8(2, 1);

    // Poll: copy client poll or set 6 (64s)
    resp.writeUInt8(msg.readUInt8(2) || 6, 2);

    // Precision: signed int8; typical -20 (~1 microsecond) to -6 (~15.6ms). We'll set -20-ish? too optimistic.
    // Use -10 (~0.000976s) as a safer claim.
    resp.writeInt8(-10, 3);

    // Root Delay / Dispersion in 16.16 fixed-point seconds
    writeUint32BE(resp, 4, fixed1616(0.010));  // 10ms
    writeUint32BE(resp, 8, fixed1616(0.020));  // 20ms

    // Reference ID: for stratum 2+ could be ASCII of upstream (e.g., "GPS\0") or IPv4 of upstream.
    // We'll use "LOCL" to mark local reference.
    resp.writeUInt8("L".charCodeAt(0), 12);
    resp.writeUInt8("O".charCodeAt(0), 13);
    resp.writeUInt8("C".charCodeAt(0), 14);
    resp.writeUInt8("L".charCodeAt(0), 15);

    // Reference Timestamp: when last set/updated from reference.
    // Since we're using system clock, set to now.
    const referenceTs = serverReceive;
    writeTimestamp(resp, 16, referenceTs);

    // Origin Timestamp: must echo client's Transmit Timestamp (t1)
    writeTimestamp(resp, 24, clientTransmit);

    // Receive Timestamp: when request arrived (t2)
    writeTimestamp(resp, 32, serverReceive);

    // Transmit Timestamp: when reply sent (t3) — set just before send
    const serverTransmit = nowNtpTimestamp();
    writeTimestamp(resp, 40, serverTransmit);

    server.send(resp, rinfo.port, rinfo.address);
  } catch {
    // Silent ignore to avoid amplification
  }
});

server.on("listening", () => {
  const addr = server.address();
  console.log(`[ntp] listening on udp://${addr.address}:${addr.port}`);
  console.log(`[ntp] NOTE: this is a minimal server using system clock (not disciplined).`);
});

server.on("error", (err) => {
  console.error("[ntp] error:", err);
  server.close();
});

server.bind(NTP_PORT, "0.0.0.0");
