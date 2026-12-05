PRAGMA foreign_keys = ON;

INSERT OR IGNORE INTO users (
  id, full_name, email, password_hash, password_salt, role, status, created_at
) VALUES
  (
    'usr-admin-01',
    'TP Admin',
    'admin@buildersclub.mm',
    '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
    'bcm-salt-admin-01',
    'admin',
    'active',
    '2026-12-01T00:00:00Z'
  ),
  (
    'usr-fnd-017',
    'Founding Member 017',
    'founding017@buildersclub.mm',
    '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
    'bcm-salt-fnd-017',
    'founding',
    'active',
    '2026-12-01T00:00:00Z'
  ),
  (
    'usr-asc-101',
    'Associate Member 101',
    'associate101@buildersclub.mm',
    '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
    'bcm-salt-asc-101',
    'associate',
    'active',
    '2026-12-01T00:00:00Z'
  );

INSERT OR IGNORE INTO memberships (
  id, user_id, invite_code, tier, is_active, issued_at
) VALUES
  ('mem-001', 'usr-admin-01', 'BCM-ADM-001', 'admin', 1, '2026-12-01T00:00:00Z'),
  ('mem-017', 'usr-fnd-017', 'BCM-FND-017', 'founding', 1, '2026-12-01T00:00:00Z'),
  ('mem-101', 'usr-asc-101', 'BCM-ASC-101', 'associate', 1, '2026-12-01T00:00:00Z');

INSERT OR IGNORE INTO applications (
  id, applicant_name, applicant_email, business_name, city, requested_tier, notes, status, reviewed_by, created_at
) VALUES
  (
    'app-001',
    'Ko Zaw',
    'zaw.business@example.mm',
    'Yangon Craft & Pantry',
    'Yangon',
    'associate',
    'Looking for packaging suppliers and unit cost benchmarking.',
    'pending',
    NULL,
    '2026-12-02T08:30:00Z'
  );

INSERT OR IGNORE INTO posts (
  id, author_id, category, title, body, vote_count, created_at
) VALUES
  (
    'pst-001',
    'usr-fnd-017',
    'Operations',
    'Managing Food & Packaging Unit Costs in Yangon',
    'Sharing practical notes on separating fixed overhead from per-unit cost before setting promo bundles.',
    2,
    '2026-12-03T09:00:00Z'
  ),
  (
    'pst-002',
    'usr-asc-101',
    'Suppliers',
    'Lead Time Checklist for Local Print & Label Vendors',
    'Always confirm sample proof turnaround and MOQ tiers before locking in seasonal packaging.',
    1,
    '2026-12-04T11:15:00Z'
  );

INSERT OR IGNORE INTO post_votes (
  id, post_id, user_id, value, created_at
) VALUES
  ('vot-001', 'pst-001', 'usr-fnd-017', 1, '2026-12-03T09:05:00Z'),
  ('vot-002', 'pst-001', 'usr-asc-101', 1, '2026-12-03T10:00:00Z'),
  ('vot-003', 'pst-002', 'usr-fnd-017', 1, '2026-12-04T11:30:00Z');

INSERT OR IGNORE INTO comments (
  id, post_id, author_id, body, created_at
) VALUES
  (
    'cmt-001',
    'pst-001',
    'usr-asc-101',
    'Break-even and bundle margin checks saved us from underpricing trial packs.',
    '2026-12-03T10:20:00Z'
  );

INSERT OR IGNORE INTO suppliers (
  id, name, category, contact_info, location, verified_badge, notes, created_at
) VALUES
  (
    'sup-001',
    'Apex Glass & Jar Supply',
    'Packaging',
    'suppliers@apexglass-mm.example',
    'Yangon',
    1,
    'Food-grade jars and tamper-evident lids; tiered MOQ pricing.',
    '2026-12-01T00:00:00Z'
  ),
  (
    'sup-002',
    'Delta Cold & Dry Logistics',
    'Logistics',
    'dispatch@deltalogistics-mm.example',
    'Yangon / Mandalay',
    1,
    'Scheduled inter-city and urban dispatch options.',
    '2026-12-01T00:00:00Z'
  );

INSERT OR IGNORE INTO resources (
  id, title, category, summary, min_role, url, created_at
) VALUES
  (
    'res-001',
    'Unit Economics & Break-Even Playbook',
    'Finance',
    'Reference guide for fixed cost allocation, contribution margin, and break-even volume.',
    'associate',
    'https://example.com/builders-club/unit-economics',
    '2026-12-01T00:00:00Z'
  ),
  (
    'res-002',
    'Founding Member Supplier Negotiation Notes',
    'Procurement',
    'Key terms and volume discount benchmarks for founding members.',
    'founding',
    'https://example.com/builders-club/founding-procurement',
    '2026-12-01T00:00:00Z'
  );
