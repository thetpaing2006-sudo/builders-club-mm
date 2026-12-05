import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';

const app = new Hono();

const SESSION_COOKIE = 'bc_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days

const INVITE_CODES = {
  'BCM-FND-017': { role: 'founding', label: 'Founding Member' },
  'BCM-ASC-101': { role: 'associate', label: 'Associate Member' },
  'BCM-ADM-001': { role: 'admin', label: 'Club Admin' },
};

const DEFAULT_SITE_SETTINGS = {
  site_name: 'BUILDERS CLUB MM',
  tagline: 'Myanmar Builders Community & Resource Hub',
  default_theme: 'light',
  default_lang: 'mm',
  announcement: '',
  maintenance_mode: false,
};

app.use(
  '/api/*',
  cors({
    origin: (origin) => origin || '*',
    credentials: true,
    allowMethods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowHeaders: ['Content-Type', 'Authorization'],
  })
);

function jsonError(c, message, status = 400) {
  return c.json({ ok: false, error: message }, status);
}

function createId(prefix = 'id') {
  return `${prefix}_${crypto.randomUUID().replace(/-/g, '')}`;
}

function normalizeText(val) {
  return typeof val === 'string' ? val.trim() : '';
}

function normalizeIdString(val) {
  if (val === null || val === undefined) return '';
  return String(val).trim();
}

async function hashPassword(password, saltHex = null) {
  const encoder = new TextEncoder();
  const saltBytes = saltHex
    ? hexToBytes(saltHex)
    : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: 100000,
      hash: 'SHA-256',
    },
    keyMaterial,
    256
  );
  return {
    salt: bytesToHex(saltBytes),
    hash: bytesToHex(new Uint8Array(derivedBits)),
  };
}

async function verifyPassword(password, storedSalt, storedHash) {
  if (!password || !storedSalt || !storedHash) return false;
  const { hash } = await hashPassword(password, storedSalt);
  return timingSafeEqualHex(hash, storedHash);
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex) {
  const clean = hex.length % 2 === 0 ? hex : `0${hex}`;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function parseSettingValue(raw) {
  if (raw === null || raw === undefined) return '';
  if (typeof raw !== 'string') return raw;
  const trimmed = raw.trim();
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  try {
    return JSON.parse(trimmed);
  } catch {
    return raw;
  }
}

function serializeSettingValue(val) {
  if (typeof val === 'string') return val;
  return JSON.stringify(val);
}

async function loadSiteSettingsMap(db) {
  const settings = { ...DEFAULT_SITE_SETTINGS };
  try {
    const { results } = await db
      .prepare(`SELECT key, value, updated_at FROM site_settings`)
      .all();
    for (const row of results || []) {
      if (row && row.key) {
        settings[row.key] = parseSettingValue(row.value);
      }
    }
  } catch {
    // Fallback to defaults if table/columns differ
  }
  return settings;
}

async function resolveInviteCode(db, code) {
  const cleanCode = normalizeText(code).toUpperCase();
  if (!cleanCode) return null;

  try {
    const row = await db
      .prepare(
        `SELECT code, role, label, max_uses, used_count, is_active, expires_at
         FROM invite_codes
         WHERE upper(code) = ?
         LIMIT 1`
      )
      .bind(cleanCode)
      .first();

    if (row) {
      if (row.is_active === 0 || row.is_active === false) {
        return { valid: false, reason: 'This invite code is inactive.' };
      }
      if (row.expires_at && new Date(row.expires_at).getTime() <= Date.now()) {
        return { valid: false, reason: 'This invite code has expired.' };
      }
      const maxUses = row.max_uses !== null && row.max_uses !== undefined ? Number(row.max_uses) : null;
      const usedCount = row.used_count !== null && row.used_count !== undefined ? Number(row.used_count) : 0;
      if (maxUses !== null && maxUses > 0 && usedCount >= maxUses) {
        return { valid: false, reason: 'This invite code has reached its usage limit.' };
      }
      return {
        valid: true,
        source: 'db',
        code: String(row.code).toUpperCase(),
        role: normalizeText(row.role).toLowerCase() || 'associate',
        label: normalizeText(row.label) || 'Invited Member',
      };
    }
  } catch {
    // Fallback to static INVITE_CODES if needed
  }

  const fallback = INVITE_CODES[cleanCode];
  if (fallback) {
    return {
      valid: true,
      source: 'static',
      code: cleanCode,
      role: fallback.role,
      label: fallback.label,
    };
  }

  return { valid: false, reason: 'Invalid invite code.' };
}

async function getCurrentUser(c) {
  const token = getCookie(c, SESSION_COOKIE);
  if (!token) return null;

  const nowIso = new Date().toISOString();
  const row = await c.env.DB.prepare(
    `SELECT
       s.id AS session_id,
       s.user_id,
       s.expires_at,
       u.email,
       u.name,
       u.role,
       u.is_verified,
       u.invite_code,
       u.created_at
     FROM sessions s
     JOIN users u ON CAST(u.id AS TEXT) = CAST(s.user_id AS TEXT)
     WHERE s.token = ? AND s.expires_at > ?
     LIMIT 1`
  )
    .bind(token, nowIso)
    .first();

  if (!row) return null;

  return {
    ...row,
    user_id: normalizeIdString(row.user_id),
    is_verified: Boolean(row.is_verified),
  };
}

function requireAuth(c, user) {
  if (!user) {
    return jsonError(c, 'Authentication required. Please log in.', 401);
  }
  return null;
}

function requireRole(c, user, allowedRoles = []) {
  const authErr = requireAuth(c, user);
  if (authErr) return authErr;
  if (!allowedRoles.includes(user.role)) {
    return jsonError(c, 'Forbidden: insufficient permissions.', 403);
  }
  return null;
}

async function createSessionForUser(c, userId) {
  const cleanUserId = normalizeIdString(userId);
  const token = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
  const sessionId = createId('sess');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_MS).toISOString();

  await c.env.DB.prepare(
    `INSERT INTO sessions (id, user_id, token, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?)`
  )
    .bind(sessionId, cleanUserId, token, expiresAt, now.toISOString())
    .run();

  setCookie(c, SESSION_COOKIE, token, {
    path: '/',
    httpOnly: true,
    sameSite: 'Lax',
    secure: true,
    maxAge: Math.floor(SESSION_TTL_MS / 1000),
  });

  return { token, expiresAt };
}

// Health check
app.get('/api/health', (c) => {
  return c.json({ ok: true, service: 'builders-club-mm', timestamp: new Date().toISOString() });
});

// ==========================================
// PUBLIC SITE SETTINGS ENDPOINT
// ==========================================

app.get('/api/settings', async (c) => {
  try {
    const settings = await loadSiteSettingsMap(c.env.DB);
    return c.json({ ok: true, settings });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to load site settings.', 500);
  }
});

// ==========================================
// AUTH & SESSION ENDPOINTS
// ==========================================

app.post('/api/auth/register', async (c) => {
  try {
    const body = await c.req.json();
    const name = normalizeText(body.name);
    const email = normalizeText(body.email).toLowerCase();
    const password = typeof body.password === 'string' ? body.password : '';
    const inviteCodeInput = normalizeText(body.invite_code || body.inviteCode).toUpperCase();

    if (!name || !email || !password || !inviteCodeInput) {
      return jsonError(c, 'Name, email, password, and invite code are required.', 400);
    }
    if (password.length < 8) {
      return jsonError(c, 'Password must be at least 8 characters.', 400);
    }

    const inviteCheck = await resolveInviteCode(c.env.DB, inviteCodeInput);
    if (!inviteCheck || !inviteCheck.valid) {
      return jsonError(c, inviteCheck?.reason || 'Invalid invite code.', 403);
    }

    const existing = await c.env.DB.prepare(
      `SELECT id FROM users WHERE lower(email) = ? LIMIT 1`
    )
      .bind(email)
      .first();

    if (existing) {
      return jsonError(c, 'An account with this email already exists.', 409);
    }

    const { salt, hash } = await hashPassword(password);
    const userId = String(createId('usr'));
    const createdAt = new Date().toISOString();
    const passwordStored = `${salt}:${hash}`;

    await c.env.DB.prepare(
      `INSERT INTO users (id, email, name, role, is_verified, invite_code, password_hash, created_at)
       VALUES (?, ?, ?, ?, 0, ?, ?, ?)`
    )
      .bind(userId, email, name, inviteCheck.role, inviteCheck.code, passwordStored, createdAt)
      .run();

    if (inviteCheck.source === 'db') {
      try {
        await c.env.DB.prepare(
          `UPDATE invite_codes
           SET used_count = COALESCE(used_count, 0) + 1
           WHERE upper(code) = ?`
        )
          .bind(inviteCheck.code)
          .run();
      } catch {
        // Ignore if used_count column is not present
      }
    }

    await createSessionForUser(c, userId);

    return c.json(
      {
        ok: true,
        user: {
          id: userId,
          email,
          name,
          role: inviteCheck.role,
          is_verified: false,
          invite_code: inviteCheck.code,
          created_at: createdAt,
        },
      },
      201
    );
  } catch (err) {
    return jsonError(c, err.message || 'Failed to register user.', 500);
  }
});

app.post('/api/auth/login', async (c) => {
  try {
    const body = await c.req.json();
    const email = normalizeText(body.email).toLowerCase();
    const password = typeof body.password === 'string' ? body.password : '';

    if (!email || !password) {
      return jsonError(c, 'Email and password are required.', 400);
    }

    const user = await c.env.DB.prepare(
      `SELECT id, email, name, role, is_verified, invite_code, password_hash, created_at
       FROM users
       WHERE lower(email) = ?
       LIMIT 1`
    )
      .bind(email)
      .first();

    if (!user || !user.password_hash || !user.password_hash.includes(':')) {
      return jsonError(c, 'Invalid email or password.', 401);
    }

    const [salt, hash] = user.password_hash.split(':');
    const valid = await verifyPassword(password, salt, hash);
    if (!valid) {
      return jsonError(c, 'Invalid email or password.', 401);
    }

    const userIdStr = normalizeIdString(user.id);
    await createSessionForUser(c, userIdStr);

    return c.json({
      ok: true,
      user: {
        id: userIdStr,
        email: user.email,
        name: user.name,
        role: user.role,
        is_verified: Boolean(user.is_verified),
        invite_code: user.invite_code,
        created_at: user.created_at,
      },
    });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to log in.', 500);
  }
});

app.post('/api/auth/logout', async (c) => {
  const token = getCookie(c, SESSION_COOKIE);
  if (token) {
    await c.env.DB.prepare(`DELETE FROM sessions WHERE token = ?`).bind(token).run();
  }
  deleteCookie(c, SESSION_COOKIE, { path: '/' });
  return c.json({ ok: true });
});

app.get('/api/auth/me', async (c) => {
  const user = await getCurrentUser(c);
  if (!user) {
    return c.json({ ok: true, user: null });
  }
  return c.json({
    ok: true,
    user: {
      id: normalizeIdString(user.user_id),
      email: user.email,
      name: user.name,
      role: user.role,
      is_verified: Boolean(user.is_verified),
      invite_code: user.invite_code,
      created_at: user.created_at,
    },
  });
});

// ==========================================
// SUPER ADMIN ENDPOINTS
// ==========================================

app.get('/api/admin/users', async (c) => {
  try {
    const user = await getCurrentUser(c);
    const authErr = requireRole(c, user, ['admin']);
    if (authErr) return authErr;

    const q = normalizeText(c.req.query('q')).toLowerCase();
    const roleFilter = normalizeText(c.req.query('role')).toLowerCase();

    let sql = `
      SELECT
        CAST(id AS TEXT) AS id,
        email,
        name,
        role,
        is_verified,
        invite_code,
        created_at
      FROM users
      WHERE 1=1
    `;
    const params = [];

    if (roleFilter && roleFilter !== 'all') {
      sql += ` AND lower(role) = ?`;
      params.push(roleFilter);
    }
    if (q) {
      sql += ` AND (lower(name) LIKE ? OR lower(email) LIKE ? OR lower(CAST(id AS TEXT)) LIKE ?)`;
      params.push(`%${q}%`, `%${q}%`, `%${q}%`);
    }

    sql += ` ORDER BY created_at DESC`;

    const { results } = await c.env.DB.prepare(sql).bind(...params).all();
    const users = (results || []).map((u) => ({
      ...u,
      id: normalizeIdString(u.id),
      is_verified: Boolean(u.is_verified),
    }));

    return c.json({ ok: true, users });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to load users.', 500);
  }
});

app.patch('/api/admin/users/:id/verify', async (c) => {
  try {
    const adminUser = await getCurrentUser(c);
    const authErr = requireRole(c, adminUser, ['admin']);
    if (authErr) return authErr;

    const targetId = normalizeIdString(c.req.param('id'));
    if (!targetId) {
      return jsonError(c, 'Valid user ID is required.', 400);
    }

    const existing = await c.env.DB.prepare(
      `SELECT CAST(id AS TEXT) AS id, email, name, role, is_verified
       FROM users
       WHERE CAST(id AS TEXT) = ?
       LIMIT 1`
    )
      .bind(targetId)
      .first();

    if (!existing) {
      return jsonError(c, 'User not found.', 404);
    }

    let nextVerified;
    try {
      const body = await c.req.json();
      if (typeof body.is_verified === 'boolean') {
        nextVerified = body.is_verified;
      } else if (typeof body.is_verified === 'number') {
        nextVerified = body.is_verified === 1;
      } else if (typeof body.verified === 'boolean') {
        nextVerified = body.verified;
      } else {
        nextVerified = !Boolean(existing.is_verified);
      }
    } catch {
      nextVerified = !Boolean(existing.is_verified);
    }

    const dbVal = nextVerified ? 1 : 0;
    await c.env.DB.prepare(
      `UPDATE users SET is_verified = ? WHERE CAST(id AS TEXT) = ?`
    )
      .bind(dbVal, targetId)
      .run();

    return c.json({
      ok: true,
      user: {
        id: normalizeIdString(existing.id),
        email: existing.email,
        name: existing.name,
        role: existing.role,
        is_verified: nextVerified,
      },
    });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to update user verification status.', 500);
  }
});

app.get('/api/admin/invites', async (c) => {
  try {
    const user = await getCurrentUser(c);
    const authErr = requireRole(c, user, ['admin']);
    if (authErr) return authErr;

    const { results } = await c.env.DB.prepare(
      `SELECT
         CAST(id AS TEXT) AS id,
         code,
         role,
         label,
         max_uses,
         used_count,
         is_active,
         expires_at,
         created_by,
         created_at
       FROM invite_codes
       ORDER BY created_at DESC`
    ).all();

    const invites = (results || []).map((inv) => ({
      ...inv,
      id: normalizeIdString(inv.id),
      is_active: inv.is_active === null || inv.is_active === undefined ? true : Boolean(inv.is_active),
      used_count: Number(inv.used_count || 0),
    }));

    return c.json({ ok: true, invites });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to load invite codes.', 500);
  }
});

app.post('/api/admin/invites', async (c) => {
  try {
    const adminUser = await getCurrentUser(c);
    const authErr = requireRole(c, adminUser, ['admin']);
    if (authErr) return authErr;

    const body = await c.req.json();
    const role = normalizeText(body.role).toLowerCase() || 'associate';
    if (!['founding', 'associate', 'admin'].includes(role)) {
      return jsonError(c, 'Role must be founding, associate, or admin.', 400);
    }

    const prefixMap = { founding: 'FND', associate: 'ASC', admin: 'ADM' };
    const randomSuffix = Array.from(crypto.getRandomValues(new Uint8Array(3)))
      .map((b) => b.toString(36).toUpperCase().padStart(2, '0'))
      .join('')
      .slice(0, 4);

    const customCode = normalizeText(body.code).toUpperCase();
    const code = customCode || `BCM-${prefixMap[role]}-${randomSuffix}`;
    const label =
      normalizeText(body.label) ||
      (role === 'admin'
        ? 'Club Admin'
        : role === 'founding'
        ? 'Founding Member'
        : 'Associate Member');

    const maxUsesRaw = body.max_uses ?? body.maxUses;
    const maxUses =
      maxUsesRaw === null || maxUsesRaw === undefined || maxUsesRaw === ''
        ? 1
        : Math.max(1, parseInt(maxUsesRaw, 10) || 1);

    const expiresAt = normalizeText(body.expires_at || body.expiresAt) || null;

    const existing = await c.env.DB.prepare(
      `SELECT id FROM invite_codes WHERE upper(code) = ? LIMIT 1`
    )
      .bind(code)
      .first();

    if (existing) {
      return jsonError(c, 'This invite code already exists.', 409);
    }

    const inviteId = String(createId('inv'));
    const createdAt = new Date().toISOString();

    await c.env.DB.prepare(
      `INSERT INTO invite_codes (id, code, role, label, max_uses, used_count, is_active, expires_at, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, 0, 1, ?, ?, ?)`
    )
      .bind(inviteId, code, role, label, maxUses, expiresAt, normalizeIdString(adminUser.user_id), createdAt)
      .run();

    return c.json(
      {
        ok: true,
        invite: {
          id: inviteId,
          code,
          role,
          label,
          max_uses: maxUses,
          used_count: 0,
          is_active: true,
          expires_at: expiresAt,
          created_by: normalizeIdString(adminUser.user_id),
          created_at: createdAt,
        },
      },
      201
    );
  } catch (err) {
    return jsonError(c, err.message || 'Failed to create invite code.', 500);
  }
});

app.patch('/api/admin/settings', async (c) => {
  try {
    const adminUser = await getCurrentUser(c);
    const authErr = requireRole(c, adminUser, ['admin']);
    if (authErr) return authErr;

    const body = await c.req.json();
    const updates = body.settings && typeof body.settings === 'object' ? body.settings : body;
    if (!updates || typeof updates !== 'object') {
      return jsonError(c, 'Settings payload is required.', 400);
    }

    const allowedKeys = Object.keys(DEFAULT_SITE_SETTINGS);
    const updatedAt = new Date().toISOString();
    const adminIdStr = normalizeIdString(adminUser.user_id);

    for (const key of allowedKeys) {
      if (Object.prototype.hasOwnProperty.call(updates, key)) {
        const serialized = serializeSettingValue(updates[key]);
        await c.env.DB.prepare(
          `INSERT INTO site_settings (key, value, updated_by, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET
             value = excluded.value,
             updated_by = excluded.updated_by,
             updated_at = excluded.updated_at`
        )
          .bind(key, serialized, adminIdStr, updatedAt)
          .run();
      }
    }

    const settings = await loadSiteSettingsMap(c.env.DB);
    return c.json({ ok: true, settings, updated_at: updatedAt });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to update site settings.', 500);
  }
});

// ==========================================
// POSTS, COMMENTS & VOTES ENDPOINTS
// ==========================================

app.get('/api/posts', async (c) => {
  try {
    const category = normalizeText(c.req.query('category'));
    const q = normalizeText(c.req.query('q')).toLowerCase();
    const user = await getCurrentUser(c);
    const currentUserId = user ? normalizeIdString(user.user_id) : null;

    let sql = `
      SELECT
        p.id,
        CAST(p.author_id AS TEXT) AS author_id,
        u.name AS author_name,
        u.role AS author_role,
        COALESCE(u.is_verified, 0) AS author_verified,
        p.category,
        p.title,
        p.content,
        p.created_at,
        COALESCE((SELECT COUNT(*) FROM post_votes pv WHERE pv.post_id = p.id), 0) AS vote_count,
        COALESCE((SELECT COUNT(*) FROM comments cm WHERE cm.post_id = p.id), 0) AS comment_count
      FROM posts p
      LEFT JOIN users u ON CAST(u.id AS TEXT) = CAST(p.author_id AS TEXT)
      WHERE 1=1
    `;
    const params = [];

    if (category && category.toLowerCase() !== 'all') {
      sql += ` AND lower(p.category) = ?`;
      params.push(category.toLowerCase());
    }
    if (q) {
      sql += ` AND (lower(p.title) LIKE ? OR lower(p.content) LIKE ?)`;
      params.push(`%${q}%`, `%${q}%`);
    }

    sql += ` ORDER BY p.created_at DESC`;

    const { results } = await c.env.DB.prepare(sql).bind(...params).all();
    const posts = results || [];

    let votedSet = new Set();
    if (currentUserId && posts.length > 0) {
      const { results: userVotes } = await c.env.DB.prepare(
        `SELECT post_id FROM post_votes WHERE CAST(user_id AS TEXT) = ?`
      )
        .bind(currentUserId)
        .all();
      votedSet = new Set((userVotes || []).map((r) => String(r.post_id)));
    }

    return c.json({
      ok: true,
      posts: posts.map((p) => ({
        ...p,
        author_id: normalizeIdString(p.author_id),
        author_verified: Boolean(p.author_verified),
        voted_by_me: votedSet.has(String(p.id)),
      })),
    });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to load posts.', 500);
  }
});

app.get('/api/posts/:id', async (c) => {
  try {
    const postId = normalizeIdString(c.req.param('id'));
    const user = await getCurrentUser(c);
    const currentUserId = user ? normalizeIdString(user.user_id) : null;

    const post = await c.env.DB.prepare(
      `SELECT
         p.id,
         CAST(p.author_id AS TEXT) AS author_id,
         u.name AS author_name,
         u.role AS author_role,
         COALESCE(u.is_verified, 0) AS author_verified,
         p.category,
         p.title,
         p.content,
         p.created_at,
         COALESCE((SELECT COUNT(*) FROM post_votes pv WHERE pv.post_id = p.id), 0) AS vote_count
       FROM posts p
       LEFT JOIN users u ON CAST(u.id AS TEXT) = CAST(p.author_id AS TEXT)
       WHERE p.id = ?
       LIMIT 1`
    )
      .bind(postId)
      .first();

    if (!post) {
      return jsonError(c, 'Post not found.', 404);
    }

    const { results: comments } = await c.env.DB.prepare(
      `SELECT
         cm.id,
         cm.post_id,
         CAST(cm.author_id AS TEXT) AS author_id,
         u.name AS author_name,
         u.role AS author_role,
         COALESCE(u.is_verified, 0) AS author_verified,
         cm.content,
         cm.created_at
       FROM comments cm
       LEFT JOIN users u ON CAST(u.id AS TEXT) = CAST(cm.author_id AS TEXT)
       WHERE cm.post_id = ?
       ORDER BY cm.created_at ASC`
    )
      .bind(postId)
      .all();

    let votedByMe = false;
    if (currentUserId) {
      const v = await c.env.DB.prepare(
        `SELECT id FROM post_votes WHERE post_id = ? AND CAST(user_id AS TEXT) = ? LIMIT 1`
      )
        .bind(postId, currentUserId)
        .first();
      votedByMe = Boolean(v);
    }

    return c.json({
      ok: true,
      post: {
        ...post,
        author_id: normalizeIdString(post.author_id),
        author_verified: Boolean(post.author_verified),
        voted_by_me: votedByMe,
        comments: (comments || []).map((cm) => ({
          ...cm,
          author_id: normalizeIdString(cm.author_id),
          author_verified: Boolean(cm.author_verified),
        })),
      },
    });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to load post.', 500);
  }
});

app.post('/api/posts', async (c) => {
  try {
    const user = await getCurrentUser(c);
    const authErr = requireRole(c, user, ['founding', 'associate', 'admin']);
    if (authErr) return authErr;

    const body = await c.req.json();
    const title = normalizeText(body.title);
    const content = normalizeText(body.content);
    const category = normalizeText(body.category) || 'General';

    if (!title || !content) {
      return jsonError(c, 'Title and content are required.', 400);
    }

    const id = createId('pst');
    const createdAt = new Date().toISOString();
    const authorIdStr = normalizeIdString(user.user_id);

    await c.env.DB.prepare(
      `INSERT INTO posts (id, author_id, category, title, content, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
      .bind(id, authorIdStr, category, title, content, createdAt)
      .run();

    return c.json(
      {
        ok: true,
        post: {
          id,
          author_id: authorIdStr,
          author_name: user.name,
          author_role: user.role,
          author_verified: Boolean(user.is_verified),
          category,
          title,
          content,
          created_at: createdAt,
          vote_count: 0,
          comment_count: 0,
          voted_by_me: false,
        },
      },
      201
    );
  } catch (err) {
    return jsonError(c, err.message || 'Failed to create post.', 500);
  }
});

app.delete('/api/posts/:id', async (c) => {
  try {
    const user = await getCurrentUser(c);
    const authErr = requireAuth(c, user);
    if (authErr) return authErr;

    const postId = normalizeIdString(c.req.param('id'));
    const post = await c.env.DB.prepare(
      `SELECT id, CAST(author_id AS TEXT) AS author_id FROM posts WHERE id = ? LIMIT 1`
    )
      .bind(postId)
      .first();

    if (!post) {
      return jsonError(c, 'Post not found.', 404);
    }

    const isOwner = normalizeIdString(post.author_id) === normalizeIdString(user.user_id);
    const isAdmin = user.role === 'admin';
    if (!isOwner && !isAdmin) {
      return jsonError(c, 'Forbidden: only the author or admin can delete this post.', 403);
    }

    await c.env.DB.prepare(`DELETE FROM comments WHERE post_id = ?`).bind(postId).run();
    await c.env.DB.prepare(`DELETE FROM post_votes WHERE post_id = ?`).bind(postId).run();
    await c.env.DB.prepare(`DELETE FROM posts WHERE id = ?`).bind(postId).run();

    return c.json({ ok: true, deleted_id: postId });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to delete post.', 500);
  }
});

app.post('/api/posts/:id/vote', async (c) => {
  try {
    const user = await getCurrentUser(c);
    const authErr = requireRole(c, user, ['founding', 'associate', 'admin']);
    if (authErr) return authErr;

    const postId = normalizeIdString(c.req.param('id'));
    const userIdStr = normalizeIdString(user.user_id);

    const post = await c.env.DB.prepare(`SELECT id FROM posts WHERE id = ? LIMIT 1`)
      .bind(postId)
      .first();
    if (!post) {
      return jsonError(c, 'Post not found.', 404);
    }

    const existingVote = await c.env.DB.prepare(
      `SELECT id FROM post_votes WHERE post_id = ? AND CAST(user_id AS TEXT) = ? LIMIT 1`
    )
      .bind(postId, userIdStr)
      .first();

    let votedByMe = false;
    if (existingVote) {
      await c.env.DB.prepare(`DELETE FROM post_votes WHERE id = ?`).bind(existingVote.id).run();
      votedByMe = false;
    } else {
      const voteId = createId('vt');
      await c.env.DB.prepare(
        `INSERT INTO post_votes (id, post_id, user_id, created_at)
         VALUES (?, ?, ?, ?)`
      )
        .bind(voteId, postId, userIdStr, new Date().toISOString())
        .run();
      votedByMe = true;
    }

    const countRow = await c.env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM post_votes WHERE post_id = ?`
    )
      .bind(postId)
      .first();

    return c.json({
      ok: true,
      post_id: postId,
      voted_by_me: votedByMe,
      vote_count: countRow ? countRow.cnt : 0,
    });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to toggle vote.', 500);
  }
});

app.post('/api/posts/:id/comments', async (c) => {
  try {
    const user = await getCurrentUser(c);
    const authErr = requireRole(c, user, ['founding', 'associate', 'admin']);
    if (authErr) return authErr;

    const postId = normalizeIdString(c.req.param('id'));
    const userIdStr = normalizeIdString(user.user_id);

    const post = await c.env.DB.prepare(`SELECT id FROM posts WHERE id = ? LIMIT 1`)
      .bind(postId)
      .first();
    if (!post) {
      return jsonError(c, 'Post not found.', 404);
    }

    const body = await c.req.json();
    const content = normalizeText(body.content);
    if (!content) {
      return jsonError(c, 'Comment content is required.', 400);
    }

    const commentId = createId('cmt');
    const createdAt = new Date().toISOString();

    await c.env.DB.prepare(
      `INSERT INTO comments (id, post_id, author_id, content, created_at)
       VALUES (?, ?, ?, ?, ?)`
    )
      .bind(commentId, postId, userIdStr, content, createdAt)
      .run();

    return c.json(
      {
        ok: true,
        comment: {
          id: commentId,
          post_id: postId,
          author_id: userIdStr,
          author_name: user.name,
          author_role: user.role,
          author_verified: Boolean(user.is_verified),
          content,
          created_at: createdAt,
        },
      },
      201
    );
  } catch (err) {
    return jsonError(c, err.message || 'Failed to add comment.', 500);
  }
});
app.get('/api/posts/:id/comments', async (c) => {
  try {
    const postId = normalizeIdString(c.req.param('id'));
    const { results } = await c.env.DB.prepare(
      `SELECT
         cm.id,
         cm.post_id,
         CAST(cm.author_id AS TEXT) AS author_id,
         u.name AS author_name,
         u.role AS author_role,
         COALESCE(u.is_verified, 0) AS author_verified,
         cm.content,
         cm.body,
         cm.created_at
       FROM comments cm
       LEFT JOIN users u ON CAST(u.id AS TEXT) = CAST(cm.author_id AS TEXT)
       WHERE cm.post_id = ?
       ORDER BY cm.created_at ASC`
    )
      .bind(postId)
      .all();

    return c.json({ ok: true, comments: results || [] });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to load comments.', 500);
  }
});
// ==========================================
// VERIFIED SUPPLIERS ENDPOINTS
// ==========================================

app.get('/api/suppliers', async (c) => {
  try {
    const trade = normalizeText(c.req.query('trade'));
    const township = normalizeText(c.req.query('township'));
    const q = normalizeText(c.req.query('q')).toLowerCase();

    let sql = `
      SELECT
        id,
        name,
        trade,
        township,
        contact_info,
        rating,
        notes,
        verified_by,
        created_at
      FROM suppliers
      WHERE 1=1
    `;
    const params = [];

    if (trade && trade.toLowerCase() !== 'all') {
      sql += ` AND lower(trade) = ?`;
      params.push(trade.toLowerCase());
    }
    if (township) {
      sql += ` AND lower(township) LIKE ?`;
      params.push(`%${township.toLowerCase()}%`);
    }
    if (q) {
      sql += ` AND (lower(name) LIKE ? OR lower(trade) LIKE ? OR lower(township) LIKE ? OR lower(notes) LIKE ?)`;
      params.push(`%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`);
    }

    sql += ` ORDER BY rating DESC, created_at DESC`;

    const { results } = await c.env.DB.prepare(sql).bind(...params).all();
    return c.json({ ok: true, suppliers: results || [] });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to load suppliers.', 500);
  }
});

app.post('/api/suppliers', async (c) => {
  try {
    const user = await getCurrentUser(c);
    const authErr = requireRole(c, user, ['founding', 'admin']);
    if (authErr) return authErr;

    const body = await c.req.json();
    const name = normalizeText(body.name);
    const trade = normalizeText(body.trade);
    const township = normalizeText(body.township);
    const contactInfo = normalizeText(body.contact_info);
    const notes = normalizeText(body.notes);
    const ratingRaw = Number(body.rating);
    const rating = Number.isFinite(ratingRaw)
      ? Math.min(5, Math.max(1, Math.round(ratingRaw * 10) / 10))
      : 4.5;

    if (!name || !trade || !township) {
      return jsonError(c, 'Supplier name, trade, and township are required.', 400);
    }

    const id = createId('sup');
    const createdAt = new Date().toISOString();

    await c.env.DB.prepare(
      `INSERT INTO suppliers (id, name, trade, township, contact_info, rating, notes, verified_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(id, name, trade, township, contactInfo, rating, notes, user.name, createdAt)
      .run();

    return c.json(
      {
        ok: true,
        supplier: {
          id,
          name,
          trade,
          township,
          contact_info: contactInfo,
          rating,
          notes,
          verified_by: user.name,
          created_at: createdAt,
        },
      },
      201
    );
  } catch (err) {
    return jsonError(c, err.message || 'Failed to add supplier.', 500);
  }
});

app.delete('/api/suppliers/:id', async (c) => {
  try {
    const user = await getCurrentUser(c);
    const authErr = requireRole(c, user, ['admin']);
    if (authErr) return authErr;

    const id = normalizeIdString(c.req.param('id'));
    await c.env.DB.prepare(`DELETE FROM suppliers WHERE id = ?`).bind(id).run();
    return c.json({ ok: true, deleted_id: id });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to delete supplier.', 500);
  }
});

// ==========================================
// RESOURCES ENDPOINTS
// ==========================================

app.get('/api/resources', async (c) => {
  try {
    const category = normalizeText(c.req.query('category'));
    const q = normalizeText(c.req.query('q')).toLowerCase();

    let sql = `
      SELECT
        id,
        title,
        category,
        summary,
        url,
        created_by,
        created_at
      FROM resources
      WHERE 1=1
    `;
    const params = [];

    if (category && category.toLowerCase() !== 'all') {
      sql += ` AND lower(category) = ?`;
      params.push(category.toLowerCase());
    }
    if (q) {
      sql += ` AND (lower(title) LIKE ? OR lower(summary) LIKE ?)`;
      params.push(`%${q}%`, `%${q}%`);
    }

    sql += ` ORDER BY created_at DESC`;

    const { results } = await c.env.DB.prepare(sql).bind(...params).all();
    return c.json({ ok: true, resources: results || [] });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to load resources.', 500);
  }
});

app.post('/api/resources', async (c) => {
  try {
    const user = await getCurrentUser(c);
    const authErr = requireRole(c, user, ['founding', 'admin']);
    if (authErr) return authErr;

    const body = await c.req.json();
    const title = normalizeText(body.title);
    const category = normalizeText(body.category) || 'Guide';
    const summary = normalizeText(body.summary);
    const url = normalizeText(body.url);

    if (!title || !summary) {
      return jsonError(c, 'Resource title and summary are required.', 400);
    }

    const id = createId('res');
    const createdAt = new Date().toISOString();

    await c.env.DB.prepare(
      `INSERT INTO resources (id, title, category, summary, url, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(id, title, category, summary, url || null, user.name, createdAt)
      .run();

    return c.json(
      {
        ok: true,
        resource: {
          id,
          title,
          category,
          summary,
          url: url || null,
          created_by: user.name,
          created_at: createdAt,
        },
      },
      201
    );
  } catch (err) {
    return jsonError(c, err.message || 'Failed to add resource.', 500);
  }
});

// ==========================================
// MEMBERSHIP APPLICATIONS ENDPOINTS
// ==========================================

app.post('/api/applications', async (c) => {
  try {
    const body = await c.req.json();
    const fullName = normalizeText(body.full_name || body.name);
    const email = normalizeText(body.email).toLowerCase();
    const phone = normalizeText(body.phone);
    const specialty = normalizeText(body.specialty || body.role_focus);
    const portfolioUrl = normalizeText(body.portfolio_url);
    const pitch = normalizeText(body.pitch || body.note);

    if (!fullName || !email || !pitch) {
      return jsonError(c, 'Full name, email, and introduction pitch are required.', 400);
    }

    const id = createId('app');
    const createdAt = new Date().toISOString();

    await c.env.DB.prepare(
      `INSERT INTO applications (id, full_name, email, phone, specialty, portfolio_url, pitch, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)`
    )
      .bind(id, fullName, email, phone || null, specialty || null, portfolioUrl || null, pitch, createdAt)
      .run();

    return c.json(
      {
        ok: true,
        application: {
          id,
          full_name: fullName,
          email,
          phone: phone || null,
          specialty: specialty || null,
          portfolio_url: portfolioUrl || null,
          pitch,
          status: 'pending',
          created_at: createdAt,
        },
      },
      201
    );
  } catch (err) {
    return jsonError(c, err.message || 'Failed to submit application.', 500);
  }
});

app.get('/api/applications', async (c) => {
  try {
    const user = await getCurrentUser(c);
    const authErr = requireRole(c, user, ['founding', 'admin']);
    if (authErr) return authErr;

    const status = normalizeText(c.req.query('status')).toLowerCase();
    let sql = `
      SELECT
        id,
        full_name,
        email,
        phone,
        specialty,
        portfolio_url,
        pitch,
        status,
        reviewed_by,
        reviewed_at,
        created_at
      FROM applications
      WHERE 1=1
    `;
    const params = [];

    if (status && status !== 'all') {
      sql += ` AND lower(status) = ?`;
      params.push(status);
    }

    sql += ` ORDER BY created_at DESC`;

    const { results } = await c.env.DB.prepare(sql).bind(...params).all();
    return c.json({ ok: true, applications: results || [] });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to load applications.', 500);
  }
});

app.patch('/api/applications/:id', async (c) => {
  try {
    const user = await getCurrentUser(c);
    const authErr = requireRole(c, user, ['admin']);
    if (authErr) return authErr;

    const id = normalizeIdString(c.req.param('id'));
    const body = await c.req.json();
    const status = normalizeText(body.status).toLowerCase();

    if (!['pending', 'approved', 'rejected'].includes(status)) {
      return jsonError(c, 'Status must be pending, approved, or rejected.', 400);
    }

    const existing = await c.env.DB.prepare(`SELECT id FROM applications WHERE id = ? LIMIT 1`)
      .bind(id)
      .first();
    if (!existing) {
      return jsonError(c, 'Application not found.', 404);
    }

    const reviewedAt = new Date().toISOString();
    await c.env.DB.prepare(
      `UPDATE applications
       SET status = ?, reviewed_by = ?, reviewed_at = ?
       WHERE id = ?`
    )
      .bind(status, user.name, reviewedAt, id)
      .run();

    return c.json({
      ok: true,
      id,
      status,
      reviewed_by: user.name,
      reviewed_at: reviewedAt,
    });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to update application status.', 500);
  }
});

// Fallback for unknown API routes
app.all('/api/*', (c) => {
  return jsonError(c, 'API endpoint not found.', 404);
});

export default app;
