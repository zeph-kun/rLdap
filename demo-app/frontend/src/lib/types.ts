// Formes renvoyées par le backend (voir backend/src/ldap/ldap.types.ts).

export interface Person {
  id: string;
  dn: string;
  uid: string;
  cn: string;
  givenName?: string;
  sn?: string;
  displayName: string;
  mail?: string;
  employeeNumber?: string;
  department?: string;
  managerDn?: string;
  locked: boolean;
  uidNumber?: number;
  gidNumber?: number;
  homeDirectory?: string;
  memberOf: string[];
  groups: string[];
}

export type PersonCard = Pick<Person, "id" | "uid" | "displayName" | "mail" | "department" | "locked">;

export interface GroupSummary {
  id: string;
  cn: string;
  gidNumber?: number;
}

export interface GroupDetail extends GroupSummary {
  dn: string;
  memberCount: number;
  members: PersonCard[];
}

export type LoginOutcome =
  | "SUCCESS"
  | "INVALID_CREDENTIALS"
  | "UNKNOWN_USER"
  | "ACCOUNT_LOCKED"
  | "NOT_IN_ACCESS_GROUP"
  | "LDAP_UNAVAILABLE";

export interface LoginEvent {
  id: number;
  login?: string;
  outcome: LoginOutcome;
  ldapMs: number;
  createdAt: string;
  user?: { uid: string; displayName: string } | null;
}

export interface Me {
  person: Person;
  isAdmin: boolean;
  appUser: { firstLoginAt: string; lastLoginAt: string; loginCount: number } | null;
  logins: LoginEvent[];
}

export interface Profile {
  person: Person;
  chain: PersonCard[];
  reports: PersonCard[];
  ldapMs: number;
}

export interface SearchResult<T> {
  items: T[];
  truncated: boolean;
  ldapMs: number;
}

export interface LdapStats {
  url: string;
  baseDn: string;
  rootDse: { namingContexts: string[]; supportedLDAPVersion: string[]; supportedControl: string[] };
  users: { count: number; ms: number };
  groups: { count: number; ms: number };
  locked: { count: number; ms: number };
  ldapMs: number;
}

export interface LoginAudit {
  events: LoginEvent[];
  byOutcome: Partial<Record<LoginOutcome, number>>;
  knownUsers: number;
}
