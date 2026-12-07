-- M1 : schéma initial. Le Core est le seul à accéder à ces tables.

CREATE TABLE users (
    id             uuid PRIMARY KEY,
    external_id    text,                      -- identifiant côté IdP, stocké tel quel (sensible à la casse)
    user_name      text NOT NULL,
    formatted_name text,
    family_name    text,
    given_name     text,
    display_name   text,
    emails         jsonb NOT NULL DEFAULT '[]',
    active         boolean NOT NULL DEFAULT true,
    password_hash  text,                      -- argon2id, jamais renvoyé par les vues
    employee_number text,
    department      text,
    manager_id      uuid REFERENCES users (id) ON DELETE SET NULL,
    uid_number      integer UNIQUE,           -- attribué par le Core, stable
    gid_number      integer UNIQUE,
    home_directory  text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

-- userName : unique, insensible à la casse (invariant).
CREATE UNIQUE INDEX users_user_name_ci ON users (lower(user_name));

-- Séquences des identifiants POSIX (stables après attribution).
CREATE SEQUENCE uid_number_seq START 10000;
CREATE SEQUENCE gid_number_seq START 10000;

CREATE TABLE groups (
    id           uuid PRIMARY KEY,
    external_id  text,
    display_name text NOT NULL,              -- unique, sert de RDN LDAP (insensible à la casse)
    gid_number   integer UNIQUE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX groups_display_name_ci ON groups (lower(display_name));

-- L'appartenance se modifie par Group.members (côté groupes).
CREATE TABLE memberships (
    group_id uuid NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    user_id  uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX memberships_user_idx ON memberships (user_id);
