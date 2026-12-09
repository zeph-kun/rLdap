/** Une entrée `inetOrgPerson` de l'annuaire, aplatie. */
export interface Person {
  /** entryUUID : identité stable (le DN change si l'uid est renommé). */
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
  /** `pwdAccountLockedTime` présent : compte désactivé (SCIM `active: false`). */
  locked: boolean;
  uidNumber?: number;
  gidNumber?: number;
  homeDirectory?: string;
  /** DN des groupes, en minuscules (comparaisons). */
  memberOf: string[];
  /** cn des groupes, pour l'affichage. */
  groups: string[];
}

/** Ce qu'une liste affiche d'une personne. */
export type PersonCard = Pick<Person, 'id' | 'uid' | 'displayName' | 'mail' | 'department' | 'locked'>;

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
  | 'SUCCESS'
  | 'INVALID_CREDENTIALS'
  | 'UNKNOWN_USER'
  | 'ACCOUNT_LOCKED'
  | 'NOT_IN_ACCESS_GROUP'
  | 'LDAP_UNAVAILABLE';

/** Un résultat accompagné de la durée des opérations LDAP qui l'ont produit. */
export type Timed<T> = T & { ldapMs: number };
