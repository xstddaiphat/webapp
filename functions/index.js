const crypto = require("crypto");
const { onRequest } = require("firebase-functions/v2/https");
const { defineSecret } = require("firebase-functions/params");
const admin = require("firebase-admin");
const { marked } = require("marked");

if (!admin.apps.length) {
  admin.initializeApp();
}

const db = admin.firestore();
const ADMIN_PASSWORD = defineSecret("ADMIN_PASSWORD");
const SESSION_SECRET = defineSecret("SESSION_SECRET");

const COOKIE_NAME = "xsktmn_session";

function toBase64Url(str) {
  return Buffer.from(str, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function fromBase64Url(b64url) {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(padded, "base64").toString("utf8");
}

function signToken(payloadB64, secret) {
  return crypto
    .createHmac("sha256", secret)
    .update(payloadB64)
    .digest("hex");
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseCookies(cookieHeader = "") {
  const result = {};
  cookieHeader.split(";").forEach((part) => {
    const idx = part.indexOf("=");
    if (idx > -1) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      result[k] = v;
    }
  });
  return result;
}

function verifySession(req, secret) {
  if (!secret) return false;
  const cookies = parseCookies(req.headers.cookie || "");
  const token = cookies[COOKIE_NAME];
  if (!token || !token.includes(".")) return false;

  const [payloadB64, sigHex] = token.split(".");
  if (!payloadB64 || !sigHex) return false;

  const expectedSig = signToken(payloadB64, secret);
  if (!timingSafeEqualStr(sigHex, expectedSig)) return false;

  try {
    const payload = JSON.parse(fromBase64Url(payloadB64));
    return payload.role === "admin" && typeof payload.exp === "number" && payload.exp > Date.now();
  } catch {
    return false;
  }
}

function toSlug(text = "") {
  return String(text)
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/[^a-z0-9\s-]/g, "")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-");
}

function escapeHtml(str = "") {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderBodyHtml(post) {
  if (post.format === "html") {
    return post.content || "";
  }
  return marked.parse(post.content || "");
}

function stripHtml(html = "") {
  return html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
}

// 1. Endpoint /api/login
exports.login = onRequest(
  { secrets: [ADMIN_PASSWORD, SESSION_SECRET], cors: false },
  (req, res) => {
    if (req.method !== "POST") {
      res.status(405).json({ ok: false, error: "Method Not Allowed" });
      return;
    }

    const expectedPass = ADMIN_PASSWORD.value();
    const sessionSecret = SESSION_SECRET.value();

    if (!expectedPass || !sessionSecret) {
      res.status(500).json({ ok: false, error: "Server chưa cấu hình biến môi trường bảo mật." });
      return;
    }

    const password = typeof req.body?.password === "string" ? req.body.password : "";
    if (!password) {
      res.status(400).json({ ok: false, error: "Vui lòng nhập mật khẩu." });
      return;
    }

    const inputHash = crypto.createHash("sha256").update(password).digest("hex");
    const expectedHash = crypto.createHash("sha256").update(expectedPass).digest("hex");

    if (!timingSafeEqualStr(inputHash, expectedHash)) {
      res.status(401).json({ ok: false, error: "Mật khẩu không chính xác." });
      return;
    }

    const exp = Date.now() + 24 * 60 * 60 * 1000;
    const payloadB64 = toBase64Url(JSON.stringify({ role: "admin", exp }));
    const signature = signToken(payloadB64, sessionSecret);
    const token = `${payloadB64}.${signature}`;

    res.setHeader(
      "Set-Cookie",
      `${COOKIE_NAME}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=86400`
    );
    res.status(200).json({ ok: true, message: "Đăng nhập thành công.", expiresAt: exp });
  }
);

// 2. Endpoint /api/posts (GET công khai cho mọi người/ẩn danh, POST yêu cầu phiên đăng nhập)
exports.postsApi = onRequest(
  { secrets: [SESSION_SECRET], cors: false },
  async (req, res) => {
    if (req.method === "GET") {
      try {
        const snap = await db.collection("posts").orderBy("createdAt", "desc").limit(50).get();
        const posts = snap.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
        res.status(200).json({ ok: true, posts });
      } catch (err) {
        res.status(500).json({ ok: false, error: "Không thể tải danh sách bài viết." });
      }
      return;
    }

    if (req.method === "POST") {
      if (!verifySession(req, SESSION_SECRET.value())) {
        res.status(401).json({ ok: false, error: "Phiên đăng nhập hết hạn hoặc không hợp lệ." });
        return;
      }

      const title = typeof req.body?.title === "string" ? req.body.title.trim() : "";
      const rawSlug = typeof req.body?.slug === "string" ? req.body.slug.trim() : "";
      const slug = toSlug(rawSlug || title);
      const thumb = typeof req.body?.thumb === "string" && req.body.thumb.trim()
        ? req.body.thumb.trim()
        : "https://cdn.upanhlaylink.com/i/SCAqUi8R.jpg";
      const tag = typeof req.body?.tag === "string" && req.body.tag.trim()
        ? req.body.tag.trim()
        : "Xổ số miền Nam hôm nay";
      const format = req.body?.format === "html" ? "html" : "markdown";
      const content = typeof req.body?.content === "string" ? req.body.content.trim() : "";

      if (!title || !slug || !content) {
        res.status(400).json({ ok: false, error: "Thiếu tiêu đề, slug hoặc nội dung." });
        return;
      }

      const postData = {
        title,
        slug,
        thumb,
        tag,
        format,
        content,
        createdAt: new Date().toISOString()
      };

      await db.collection("posts").doc(slug).set(postData, { merge: true });
      res.status(200).json({ ok: true, post: postData });
      return;
    }

    res.status(405).json({ ok: false, error: "Method Not Allowed" });
  }
);

// 3. Trang chi tiết từng bài viết tại /bai-viet/:slug để Googlebot index & người dùng ẩn danh đọc trực tiếp
exports.articlePage = onRequest({ cors: false }, async (req, res) => {
  const match = (req.path || "").match(/^\/bai-viet\/([a-z0-9-]+)\/?$/i);
  const slug = match ? toSlug(match[1]) : "";

  if (!slug) {
    res.status(404).send("<h1>404 - Không tìm thấy bài viết</h1>");
    return;
  }

  const doc = await db.collection("posts").doc(slug).get();
  if (!doc.exists) {
    res.status(404).send("<h1>404 - Bài viết không tồn tại</h1>");
    return;
  }

  const post = doc.data();
  const bodyHtml = renderBodyHtml(post);
  const description = stripHtml(bodyHtml).slice(0, 155);
  const canonicalUrl = `https://${req.hostname}/bai-viet/${encodeURIComponent(post.slug)}`;

  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", "public, max-age=300, s-maxage=600");
  res.status(200).send(`<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(post.title)} - xsktmnxosodaiphat</title>
  <meta name="description" content="${escapeHtml(description)}">
  <meta name="robots" content="index,follow">
  <link rel="canonical" href="${escapeHtml(canonicalUrl)}">
  <meta property="og:type" content="article">
  <meta property="og:title" content="${escapeHtml(post.title)}">
  <meta property="og:description" content="${escapeHtml(description)}">
  <meta property="og:image" content="${escapeHtml(post.thumb)}">
  <meta property="og:url" content="${escapeHtml(canonicalUrl)}">
  <style>
    body { font-family: system-ui, sans-serif; background: #0f0b08; color: #f7f2ea; margin: 0; padding: 24px; line-height: 1.7; }
    .wrap { max-width: 820px; margin: 0 auto; background: #170f0b; border: 1px solid #4a291d; border-radius: 20px; padding: 28px; }
    img.thumb { width: 100%; max-height: 420px; object-fit: cover; border-radius: 14px; margin: 16px 0; }
    a { color: #fbbf24; }
    .meta { font-size: 13px; color: #dfbe9b; margin-bottom: 12px; }
  </style>
</head>
<body>
  <article class="wrap">
    <div class="meta"><a href="/">← Trang chủ</a> • <span>${escapeHtml(post.tag || "XSMN")}</span></div>
    <h1>${escapeHtml(post.title)}</h1>
    <img class="thumb" src="${escapeHtml(post.thumb)}" alt="${escapeHtml(post.title)}">
    <div>${bodyHtml}</div>
  </article>
</body>
</html>`);
});
