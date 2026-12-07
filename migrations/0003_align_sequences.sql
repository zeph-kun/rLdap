-- Aligne les séquences POSIX sur les valeurs explicites insérées par le
-- seed (0002) : sans cela, le premier nextval() entrerait en collision
-- avec une ligne seedée (contrainte UNIQUE uid_number/gid_number).

SELECT setval('uid_number_seq',
              COALESCE((SELECT MAX(uid_number) FROM users), 10000));
SELECT setval('gid_number_seq',
              COALESCE((SELECT GREATEST(
                            (SELECT COALESCE(MAX(gid_number), 0) FROM users),
                            (SELECT COALESCE(MAX(gid_number), 0) FROM groups)
                        )), 10000));
