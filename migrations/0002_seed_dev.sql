-- Jeu de données de démonstration (idempotent), uniquement pour le dev.
-- Les mots de passe sont NULL : ils se posent via SCIM (M2) ou un outil dédié.

INSERT INTO users (id, user_name, formatted_name, family_name, given_name, display_name,
                   emails, active, employee_number, department,
                   uid_number, gid_number, home_directory)
VALUES
  ('11111111-1111-1111-1111-111111111111', 'alice',
   'Alice Martin', 'Martin', 'Alice', 'Alice Martin',
   '[{"value":"alice@example.org","type":"work","primary":true}]'::jsonb,
   true, 'E0001', 'Engineering', 10000, 10000, '/home/alice'),
  ('22222222-2222-2222-2222-222222222222', 'bob',
   'Bob Durand', 'Durand', 'Bob', 'Bob Durand',
   '[{"value":"bob@example.org","type":"work"},{"value":"bob.perso@example.org","type":"home"}]'::jsonb,
   true, 'E0002', 'Sales', 10001, 10001, '/home/bob'),
  ('33333333-3333-3333-3333-333333333333', 'carol',
   NULL, 'N/A', 'Carol', 'Carol',
   '[]'::jsonb,
   false, NULL, NULL, 10002, 10002, '/home/carol')
ON CONFLICT (id) DO NOTHING;

INSERT INTO groups (id, display_name, gid_number)
VALUES
  ('aaaa1111-1111-1111-1111-111111111111', 'engineering', 10000),
  ('aaaa2222-2222-2222-2222-222222222222', 'sales', 10001)
ON CONFLICT (id) DO NOTHING;

INSERT INTO memberships (group_id, user_id)
VALUES
  ('aaaa1111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111'),
  ('aaaa1111-1111-1111-1111-111111111111', '22222222-2222-2222-2222-222222222222'),
  ('aaaa2222-2222-2222-2222-222222222222', '33333333-3333-3333-3333-333333333333')
ON CONFLICT DO NOTHING;
