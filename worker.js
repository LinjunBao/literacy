async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function normalizeUser(username) {
  return String(username || "")
    .trim()
    .toLowerCase()
    .replace(/\s+/g, "_");
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

async function handleApi(request, env, url) {
  const kv = env.LITERACY_KV;
  if (!kv) {
    return jsonResponse({
      ok: true,
      cloud: false,
      reason: "KV_NOT_BOUND",
    });
  }

  if (url.pathname === "/api/auth/register" && request.method === "POST") {
    const { username, pin, securityKey, initialState } = await request.json();
    const expectedKey = String(env.SIGNUP_SECURITY_KEY || "").trim();
    if (!expectedKey) {
      return jsonResponse(
        { ok: false, error: "尚未配置注册安全码 (SIGNUP_SECURITY_KEY)，请先在 Cloudflare 后台设置" },
        403
      );
    }
    if (!securityKey || (await sha256Hex(String(securityKey).trim())) !== (await sha256Hex(expectedKey))) {
      return jsonResponse({ ok: false, error: "注册安全码不正确，无法新建账号" }, 403);
    }

    const norm = normalizeUser(username);
    if (!norm || norm.length > 32) {
      return jsonResponse({ ok: false, error: "请输入 1-32 位昵称" }, 400);
    }
    if (!pin || String(pin).length < 4) {
      return jsonResponse({ ok: false, error: "密码至少 4 位" }, 400);
    }

    const key = `user:${norm}`;
    const existing = await kv.get(key, "json");
    if (existing) {
      return jsonResponse({ ok: false, error: "该昵称已存在，请直接登录" }, 409);
    }

    const pinHash = await sha256Hex(`${norm}:${pin}`);
    const record = {
      username: String(username).trim(),
      norm,
      pinHash,
      state: initialState || null,
      updatedAt: Date.now(),
    };
    await kv.put(key, JSON.stringify(record));
    return jsonResponse({
      ok: true,
      cloud: true,
      username: record.username,
      token: pinHash,
      state: record.state,
      updatedAt: record.updatedAt,
    });
  }

  if (url.pathname === "/api/auth/login" && request.method === "POST") {
    const { username, pin } = await request.json();
    const norm = normalizeUser(username);
    if (!norm || !pin) {
      return jsonResponse({ ok: false, error: "请输入昵称和密码" }, 400);
    }

    const key = `user:${norm}`;
    const record = await kv.get(key, "json");
    if (!record) {
      return jsonResponse({ ok: false, error: "账号不存在，请先新建账号" }, 404);
    }

    const pinHash = await sha256Hex(`${norm}:${pin}`);
    if (pinHash !== record.pinHash) {
      return jsonResponse({ ok: false, error: "密码不正确，请重试" }, 401);
    }

    return jsonResponse({
      ok: true,
      cloud: true,
      username: record.username,
      token: pinHash,
      state: record.state || null,
      updatedAt: record.updatedAt || Date.now(),
    });
  }

  if (url.pathname === "/api/progress") {
    const authHeader = request.headers.get("authorization") || "";
    const token = authHeader.replace(/^Bearer\s+/i, "").trim();
    const username = url.searchParams.get("u") || request.headers.get("x-literacy-user") || "";
    const norm = normalizeUser(username);
    if (!norm || !token) {
      return jsonResponse({ ok: false, error: "未登录" }, 401);
    }

    const key = `user:${norm}`;
    const record = await kv.get(key, "json");
    if (!record || record.pinHash !== token) {
      return jsonResponse({ ok: false, error: "登录已失效，请重新登录" }, 401);
    }

    if (request.method === "GET") {
      return jsonResponse({
        ok: true,
        cloud: true,
        username: record.username,
        state: record.state || null,
        updatedAt: record.updatedAt || Date.now(),
      });
    }

    if (request.method === "POST") {
      const { state } = await request.json();
      record.state = state;
      record.updatedAt = Date.now();
      await kv.put(key, JSON.stringify(record));
      return jsonResponse({
        ok: true,
        cloud: true,
        updatedAt: record.updatedAt,
      });
    }
  }

  return jsonResponse({ ok: false, error: "Not found" }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      try {
        return await handleApi(request, env, url);
      } catch (err) {
        return jsonResponse({ ok: false, error: "服务器异常，请稍后重试" }, 500);
      }
    }
    return env.ASSETS.fetch(request);
  },
};
