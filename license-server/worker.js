// Cloudflare Worker: MCGS Recovery Tool Online License Server
// Endpoints:
//   GET  /health         -> { ok: true }
//   POST /activate       -> { key, machine_id } -> { ok, token (MCGS1...), expires_unix, offline_until, switched }
//   POST /bind-usb       -> { key, usb_id } -> { ok, token (MCGS1...), expires_unix, switched }
//   POST /admin/create   -> (Bearer ADMIN_SECRET) { days?, note?, max_switches_30d? } -> { ok, key, days, note }
//   POST /admin/revoke   -> (Bearer ADMIN_SECRET) { key, revoked? } -> { ok, key, revoked }
//   GET  /admin/list     -> (Bearer ADMIN_SECRET) -> { ok, items }

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

function unhex(hexStr) {
  const s = (hexStr || "").trim();
  if (s.length !== 64) throw new Error("Invalid 32-byte hex private key");
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function b64url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function generateShortKey() {
  const rnd = new Uint8Array(12);
  crypto.getRandomValues(rnd);
  let chars = "";
  for (let i = 0; i < 12; i++) {
    chars += ALPHABET[rnd[i] % ALPHABET.length];
  }
  return `MCGS-${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`;
}

function normalizeShortKey(raw) {
  return (raw || "").trim().toUpperCase().replace(/\s+/g, "");
}

async function signLicenseToken(privHex, payloadObj) {
  const seed = unhex(privHex);
  const pkcs8 = new Uint8Array(PKCS8_ED25519_PREFIX.length + seed.length);
  pkcs8.set(PKCS8_ED25519_PREFIX, 0);
  pkcs8.set(seed, PKCS8_ED25519_PREFIX.length);
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  const payloadBytes = new TextEncoder().encode(JSON.stringify(payloadObj));
  const sigBuf = await crypto.subtle.sign("Ed25519", key, payloadBytes);
  return `MCGS1.${b64url(payloadBytes)}.${b64url(new Uint8Array(sigBuf))}`;
}

function checkAdmin(request, env) {
  const secret = (env.ADMIN_SECRET || "").trim();
  if (!secret) return false;
  const auth = request.headers.get("authorization") || "";
  return auth === `Bearer ${secret}`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET" && path === "/health") {
      return json({ ok: true, service: "mcgs-license", has_key: Boolean(env.MCGS_LICENSE_PRIVATE_KEY) });
    }

    if (request.method === "POST" && path === "/activate") {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ error: "Dữ liệu yêu cầu không hợp lệ." }, 400);
      }
      const shortKey = normalizeShortKey(body.key);
      const machineId = (body.machine_id || "").trim().toUpperCase();
      if (!shortKey || !machineId) {
        return json({ error: "Thiếu mã key hoặc mã máy." }, 400);
      }
      const kvKey = `lic:${shortKey}`;
      const raw = await env.LICENSES.get(kvKey);
      if (!raw) {
        return json({ error: "Mã key không tồn tại. Kiểm tra lại mã key." }, 404);
      }
      const rec = JSON.parse(raw);
      if (rec.revoked) {
        return json({ error: "Mã key này đã bị khóa/thu hồi. Liên hệ người bán." }, 403);
      }
      const now = Math.floor(Date.now() / 1000);
      if (!rec.activated_at) {
        rec.activated_at = now;
        rec.expires_at = rec.days > 0 ? now + rec.days * 86400 : 0;
        rec.machine_id = machineId;
      }
      if (rec.expires_at > 0 && now > rec.expires_at) {
        return json({ error: "Mã key đã hết hạn sử dụng. Liên hệ người bán để gia hạn." }, 403);
      }

      let switched = false;
      const maxDevices = typeof rec.max_devices === "number" ? rec.max_devices : 3;
      const machines = Array.isArray(rec.machines)
        ? rec.machines
        : (rec.machine_id ? [rec.machine_id] : []);

      if (!machines.includes(machineId)) {
        if (maxDevices === 0 || machines.length < maxDevices) {
          machines.push(machineId);
        } else {
          const window30d = now - 30 * 86400;
          const recent = (rec.switches || []).filter((ts) => ts >= window30d);
          const maxSw = rec.max_switches_30d || 5;
          if (recent.length >= maxSw) {
            return json({
              error: `Mã key đã đạt giới hạn chuyển máy (${maxSw} lần trong 30 ngày). Liên hệ hỗ trợ.`,
            }, 429);
          }
          recent.push(now);
          rec.switches = recent;
          machines.shift();
          machines.push(machineId);
          switched = true;
        }
      }
      rec.machines = machines;
      rec.machine_id = machineId;

      rec.last_seen = now;
      await env.LICENSES.put(kvKey, JSON.stringify(rec));

      // Offline cache 30 ngày (giới hạn bởi expires_at nếu có hạn sử dụng)
      let offlineUntil = now + 30 * 86400;
      if (rec.expires_at > 0 && offlineUntil > rec.expires_at) {
        offlineUntil = rec.expires_at;
      }

      if (!env.MCGS_LICENSE_PRIVATE_KEY) {
        return json({ error: "Server chưa được cấu hình khóa ký bản quyền." }, 500);
      }

      const payload = {
        product: "mcgs-recovery",
        machine: machineId,
        plan: "full",
        issued_unix: now,
        expires_unix: rec.expires_at || 0,
        offline_until: offlineUntil,
        short_key: shortKey,
      };
      const token = await signLicenseToken(env.MCGS_LICENSE_PRIVATE_KEY, payload);
      return json({
        ok: true,
        token,
        expires_unix: rec.expires_at || 0,
        offline_until: offlineUntil,
        switched,
      });
    }

    if (request.method === "POST" && path === "/bind-usb") {
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ error: "Dữ liệu yêu cầu không hợp lệ." }, 400);
      }
      const shortKey = normalizeShortKey(body.key);
      const usbId = (body.usb_id || "").trim().toUpperCase();
      if (!shortKey || !usbId || !usbId.startsWith("USB-") || usbId.length < 12) {
        return json({ error: "Thiếu mã key hoặc mã USB không hợp lệ." }, 400);
      }
      const kvKey = `lic:${shortKey}`;
      const raw = await env.LICENSES.get(kvKey);
      if (!raw) {
        return json({ error: "Mã key không tồn tại." }, 404);
      }
      const rec = JSON.parse(raw);
      if (rec.revoked) {
        return json({ error: "Mã key này đã bị khóa/thu hồi. Liên hệ người bán." }, 403);
      }
      const now = Math.floor(Date.now() / 1000);
      if (!rec.activated_at) {
        rec.activated_at = now;
        rec.expires_at = rec.days > 0 ? now + rec.days * 86400 : 0;
      }
      if (rec.expires_at > 0 && now > rec.expires_at) {
        return json({ error: "Mã key đã hết hạn sử dụng. Liên hệ người bán để gia hạn." }, 403);
      }

      let switched = false;
      const maxDevices = typeof rec.max_devices === "number" ? rec.max_devices : 3;
      const machines = Array.isArray(rec.machines)
        ? rec.machines
        : (rec.machine_id ? [rec.machine_id] : []);

      if (!machines.includes(usbId)) {
        if (maxDevices === 0 || machines.length < maxDevices) {
          machines.push(usbId);
        } else {
          const window30d = now - 30 * 86400;
          const recent = (rec.switches || []).filter((ts) => ts >= window30d);
          const maxSw = rec.max_switches_30d || 5;
          if (recent.length >= maxSw) {
            return json({
              error: `Mã key đã đạt giới hạn chuyển thiết bị (${maxSw} lần trong 30 ngày). Liên hệ hỗ trợ.`,
            }, 429);
          }
          recent.push(now);
          rec.switches = recent;
          machines.shift();
          machines.push(usbId);
          switched = true;
        }
      }
      rec.machines = machines;
      rec.last_seen = now;
      await env.LICENSES.put(kvKey, JSON.stringify(rec));

      if (!env.MCGS_LICENSE_PRIVATE_KEY) {
        return json({ error: "Server chưa được cấu hình khóa ký bản quyền." }, 500);
      }

      // USB Key dùng offline 100% theo hạn expires_unix của key (không giới hạn 30 ngày).
      const payload = {
        product: "mcgs-recovery",
        machine: usbId,
        plan: "full",
        issued_unix: now,
        expires_unix: rec.expires_at || 0,
        offline_until: 0,
        short_key: shortKey,
      };
      const token = await signLicenseToken(env.MCGS_LICENSE_PRIVATE_KEY, payload);
      return json({
        ok: true,
        token,
        expires_unix: rec.expires_at || 0,
        switched,
      });
    }

    // ---- Admin routes ----
    if (path.startsWith("/admin/")) {
      if (!checkAdmin(request, env)) {
        return json({ error: "Unauthorized" }, 401);
      }
      if (request.method === "POST" && path === "/admin/create") {
        const body = await request.json().catch(() => ({}));
        const days = typeof body.days === "number" ? body.days : 365;
        const maxDevices = typeof body.max_devices === "number" ? body.max_devices : 3;
        const note = String(body.note || "").trim();
        const maxSwitches = typeof body.max_switches_30d === "number" ? body.max_switches_30d : 5;
        let shortKey = body.custom_key ? normalizeShortKey(body.custom_key) : generateShortKey();
        if (await env.LICENSES.get(`lic:${shortKey}`)) {
          shortKey = generateShortKey();
        }
        const rec = {
          key: shortKey,
          note,
          days,
          max_devices: maxDevices,
          created_at: Math.floor(Date.now() / 1000),
          activated_at: null,
          expires_at: null,
          machine_id: null,
          machines: [],
          switches: [],
          max_switches_30d: maxSwitches,
          revoked: false,
        };
        await env.LICENSES.put(`lic:${shortKey}`, JSON.stringify(rec));
        return json({ ok: true, key: shortKey, days, max_devices: maxDevices, note });
      }
      if (request.method === "POST" && path === "/admin/revoke") {
        const body = await request.json().catch(() => ({}));
        const shortKey = normalizeShortKey(body.key);
        const raw = await env.LICENSES.get(`lic:${shortKey}`);
        if (!raw) return json({ error: "Không tìm thấy key" }, 404);
        const rec = JSON.parse(raw);
        rec.revoked = body.revoked !== false;
        await env.LICENSES.put(`lic:${shortKey}`, JSON.stringify(rec));
        return json({ ok: true, key: shortKey, revoked: rec.revoked });
      }
      if (request.method === "GET" && path === "/admin/list") {
        const list = await env.LICENSES.list({ prefix: "lic:" });
        const items = [];
        for (const k of list.keys) {
          const raw = await env.LICENSES.get(k.name);
          if (raw) items.push(JSON.parse(raw));
        }
        return json({ ok: true, count: items.length, items });
      }
    }

    return json({ error: "Not found" }, 404);
  },
};
