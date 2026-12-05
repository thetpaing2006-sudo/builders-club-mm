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
       u.invite_code,
       u.created_at
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token = ? AND s.expires_at > ?
     LIMIT 1`
  )
    .bind(token, nowIso)
    .first();

  return row || null;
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
  const token = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
  const sessionId = createId('sess');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_MS).toISOString();

  await c.env.DB.prepare(
    `INSERT INTO sessions (id, user_id, token, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?)`
  )
    .bind(sessionId, userId, token, expiresAt, now.toISOString())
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
// AUTH & SESSION ENDPOINTS
// ==========================================

app.post('/api/auth/register', async (c) => {
  try {
    const body = await c.req.json();
    const name = normalizeText(body.name);
    const email = normalizeText(body.email).toLowerCase();
    const password = typeof body.password === 'string' ? body.password : '';
    const inviteCode = normalizeText(body.invite_code || body.inviteCode).toUpperCase();

    if (!name || !email || !password || !inviteCode) {
      return jsonError(c, 'Name, email, password, and invite code are required.', 400);
    }
    if (password.length < 8) {
      return jsonError(c, 'Password must be at least 8 characters.', 400);
    }

    const inviteMeta = INVITE_CODES[inviteCode];
    if (!inviteMeta) {
      return jsonError(c, 'Invalid invite code.', 403);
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
    const userId = createId('usr');
    const createdAt = new Date().toISOString();
    const passwordStored = `${salt}:${hash}`;

    await c.env.DB.prepare(
      `INSERT INTO users (id, email, name, role, invite_code, password_hash, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(userId, email, name, inviteMeta.role, inviteCode, passwordStored, createdAt)
      .run();

    await createSessionForUser(c, userId);

    return c.json(
      {
        ok: true,
        user: {
          id: userId,
          email,
          name,
          role: inviteMeta.role,
          invite_code: inviteCode,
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
      `SELECT id, email, name, role, invite_code, password_hash, created_at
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

    await createSessionForUser(c, user.id);

    return c.json({
      ok: true,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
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
      id: user.user_id,
      email: user.email,
      name: user.name,
      role: user.role,
      invite_code: user.invite_code,
      created_at: user.created_at,
    },
  });
});

// ==========================================
// POSTS, COMMENTS & VOTES ENDPOINTS
// ==========================================

app.get('/api/posts', async (c) => {
  try {
    const category = normalizeText(c.req.query('category'));
    const q = normalizeText(c.req.query('q')).toLowerCase();
    const user = await getCurrentUser(c);
    const currentUserId = user ? user.user_id : null;

    let sql = `
      SELECT
        p.id,
        p.author_id,
        u.name AS author_name,
        u.role AS author_role,
        p.category,
        p.title,
        p.content,
        p.created_at,
        COALESCE((SELECT COUNT(*) FROM post_votes pv WHERE pv.post_id = p.id), 0) AS vote_count,
        COALESCE((SELECT COUNT(*) FROM comments cm WHERE cm.post_id = p.id), 0) AS comment_count
      FROM posts p
      LEFT JOIN users u ON u.id = p.author_id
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
        `SELECT post_id FROM post_votes WHERE user_id = ?`
      )
        .bind(currentUserId)
        .all();
      votedSet = new Set((userVotes || []).map((r) => r.post_id));
    }

    return c.json({
      ok: true,
      posts: posts.map((p) => ({
        ...p,
        voted_by_me: votedSet.has(p.id),
      })),
    });
  } catch (err) {
    return jsonError(c, err.message || 'Failed to load posts.', 500);
  }
});

app.get('/api/posts/:id', async (c) => {
  try {
    const postId = c.req.param('id');
    const user = await getCurrentUser(c);
    const currentUserId = user ? user.user_id : null;

    const post = await c.env.DB.prepare(
      `SELECT
         p.id,
         p.author_id,
         u.name AS author_name,
         u.role AS author_role,
         p.category,
         p.title,
         p.content,
         p.created_at,
         COALESCE((SELECT COUNT(*) FROM post_votes pv WHERE pv.post_id = p.id), 0) AS vote_count
       FROM posts p
       LEFT JOIN users u ON u.id = p.author_id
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
         cm.author_id,
         u.name AS author_name,
         u.role AS author_role,
         cm.content,
         cm.created_at
       FROM comments cm
       LEFT JOIN users u ON u.id = cm.author_id
       WHERE cm.post_id = ?
       ORDER BY cm.created_at ASC`
    )
      .bind(postId)
      .all();

    let votedByMe = false;
    if (currentUserId) {
      const v = await c.env.DB.prepare(
        `SELECT id FROM post_votes WHERE post_id = ? AND user_id = ? LIMIT 1`
      )
        .bind(postId, currentUserId)
        .first();
      votedByMe = Boolean(v);
    }

    return c.json({
      ok: true,
      post: {
        ...post,
        voted_by_me: votedByMe,
        comments: comments || [],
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

    await c.env.DB.prepare(
      `INSERT INTO posts (id, author_id, category, title, content, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
      .bind(id, user.user_id, category, title, content, createdAt)
      .run();

    return c.json(
      {
        ok: true,
        post: {
          id,
          author_id: user.user_id,
          author_name: user.name,
          author_role: user.role,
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

    const postId = c.req.param('id');
    const post = await c.env.DB.prepare(`SELECT id, author_id FROM posts WHERE id = ? LIMIT 1`)
      .bind(postId)
      .first();

    if (!post) {
      return jsonError(c, 'Post not found.', 404);
    }

    const isOwner = post.author_id === user.user_id;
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

    const postId = c.req.param('id');
    const post = await c.env.DB.prepare(`SELECT id FROM posts WHERE id = ? LIMIT 1`)
      .bind(postId)
      .first();
    if (!post) {
      return jsonError(c, 'Post not found.', 404);
    }

    const existingVote = await c.env.DB.prepare(
      `SELECT id FROM post_votes WHERE post_id = ? AND user_id = ? LIMIT 1`
    )
      .bind(postId, user.user_id)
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
        .bind(voteId, postId, user.user_id, new Date().toISOString())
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

    const postId = c.req.param('id');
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
      .bind(commentId, postId, user.user_id, content, createdAt)
      .run();

    return c.json(
      {
        ok: true,
        comment: {
          id: commentId,
          post_id: postId,
          author_id: user.user_id,
          author_name: user.name,
          author_role: user.role,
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

    const id = c.req.param('id');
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

    const id = c.req.param('id');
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
