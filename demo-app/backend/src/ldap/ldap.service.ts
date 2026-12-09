import { Inject, Injectable, Logger } from '@nestjs/common';
import { Client, InvalidCredentialsError, escapeFilter, type Entry, type SearchOptions } from 'ldapts';
import { APP_CONFIG, type AppConfig } from '../config.js';
import type { GroupDetail, GroupSummary, LoginOutcome, Person, PersonCard, Timed } from './ldap.types.js';

/** Attributs lus pour une fiche complète. */
const PERSON_ATTRS = [
  'entryUUID', 'uid', 'cn', 'givenName', 'sn', 'displayName', 'mail', 'employeeNumber',
  'departmentNumber', 'manager', 'memberOf', 'pwdAccountLockedTime', 'uidNumber', 'gidNumber',
  'homeDirectory',
];
/** Attributs lus pour une ligne de liste. */
const CARD_ATTRS = ['entryUUID', 'uid', 'cn', 'mail', 'departmentNumber', 'pwdAccountLockedTime'];

/**
 * Tout l'accès à l'annuaire passe ici.
 *
 * - Les lectures se font sous le compte de service (l'annuaire refuse
 *   l'anonyme) ; l'authentification d'un utilisateur est un bind avec son
 *   propre DN et son mot de passe : l'application ne voit jamais de hash.
 * - Chaque appel ouvre une connexion et la ferme : simple et sans état à
 *   resynchroniser (une connexion locale coûte une fraction de milliseconde).
 * - Les filtres sont construits avec `escapeFilter` : une saisie comme
 *   `*)(uid=*` reste une valeur, pas de la syntaxe (injection LDAP).
 * - L'annuaire plafonne une recherche à 100 entrées ; au-delà, on pagine
 *   (contrôle RFC 2696, `paged`).
 */
@Injectable()
export class LdapService {
  private readonly logger = new Logger(LdapService.name);

  constructor(@Inject(APP_CONFIG) private readonly config: AppConfig) {}

  // ---- authentification ---------------------------------------------

  /**
   * Recherche du DN par `uid`, puis bind avec le mot de passe saisi, puis
   * contrôle du groupe d'accès. Le motif d'un refus sert à l'audit ;
   * l'utilisateur ne voit qu'un message générique.
   */
  async authenticate(login: string, password: string): Promise<Timed<{ outcome: LoginOutcome; person?: Person }>> {
    // Un mot de passe vide ferait un bind « non authentifié » (RFC 4513
    // §5.1.2), qu'un annuaire permissif accepterait : on le refuse ici.
    if (password.length === 0) return { outcome: 'INVALID_CREDENTIALS', ldapMs: 0 };
    return this.timed(async () => {
      let person: Person | undefined;
      try {
        person = await this.asService((c) => this.findOnePerson(c, escapeFilter`(uid=${login})`));
      } catch (err) {
        this.logger.error(`annuaire injoignable : ${String(err)}`);
        return { outcome: 'LDAP_UNAVAILABLE' as const };
      }
      if (!person) return { outcome: 'UNKNOWN_USER' as const };

      const userClient = this.client();
      try {
        await userClient.bind(person.dn, password);
      } catch (err) {
        if (err instanceof InvalidCredentialsError) {
          // L'annuaire refuse un compte désactivé comme un mauvais mot de
          // passe ; le compte de service, lui, voit pwdAccountLockedTime.
          return { outcome: person.locked ? ('ACCOUNT_LOCKED' as const) : ('INVALID_CREDENTIALS' as const), person };
        }
        this.logger.error(`bind de ${person.dn} : ${String(err)}`);
        return { outcome: 'LDAP_UNAVAILABLE' as const, person };
      } finally {
        await userClient.unbind().catch(() => undefined);
      }

      if (!person.memberOf.includes(this.config.LDAP_ACCESS_GROUP.toLowerCase())) {
        return { outcome: 'NOT_IN_ACCESS_GROUP' as const, person };
      }
      return { outcome: 'SUCCESS' as const, person };
    });
  }

  /** Relit l'utilisateur d'un jeton, à chaque requête : un changement dans l'annuaire s'applique aussitôt. */
  async findPersonById(id: string): Promise<Person | undefined> {
    return this.asService((c) => this.findOnePerson(c, escapeFilter`(entryUUID=${id})`));
  }

  isAdmin(person: Person): boolean {
    return person.memberOf.includes(this.config.LDAP_ADMIN_GROUP.toLowerCase());
  }

  hasAccess(person: Person): boolean {
    return !person.locked && person.memberOf.includes(this.config.LDAP_ACCESS_GROUP.toLowerCase());
  }

  // ---- annuaire -----------------------------------------------------

  /** Fiche, manager, chaîne hiérarchique jusqu'au sommet, collaborateurs directs. */
  async profile(uid: string) {
    return this.timed(() =>
      this.asService(async (c) => {
        const person = await this.findOnePerson(c, escapeFilter`(uid=${uid})`);
        if (!person) return { person: undefined, chain: [], reports: [] };
        const chain: PersonCard[] = [];
        const seen = new Set([person.dn.toLowerCase()]);
        let next = person.managerDn;
        // Remonte `manager` (garde contre un cycle et une chaîne anormale).
        while (next && !seen.has(next.toLowerCase()) && chain.length < 20) {
          seen.add(next.toLowerCase());
          const boss = await this.readEntry(c, next, PERSON_ATTRS);
          if (!boss) break;
          const p = toPerson(boss);
          chain.push(toCard(p));
          next = p.managerDn;
        }
        const reports = await this.searchPaged(c, this.config.peopleDn,
          escapeFilter`(manager=${person.dn})`, CARD_ATTRS);
        return {
          person,
          chain,
          reports: reports.map((e) => toCard(toPerson(e))).sort(byName),
        };
      }),
    );
  }

  /** Recherche par sous-chaîne sur uid, cn et mail ; 50 résultats au plus. */
  async searchPeople(q: string) {
    const term = q.trim();
    const filter = term
      ? escapeFilter`(|(uid=*${term}*)(cn=*${term}*)(mail=*${term}*))`
      : '(uid=*)';
    return this.timed(() =>
      this.asService(async (c) => {
        const { entries, truncated } = await this.searchLimited(c, this.config.peopleDn, filter, CARD_ATTRS, 50);
        return { items: entries.map((e) => toCard(toPerson(e))).sort(byName), truncated };
      }),
    );
  }

  async searchGroups(q: string) {
    const term = q.trim();
    const filter = term ? escapeFilter`(cn=*${term}*)` : '(cn=*)';
    return this.timed(() =>
      this.asService(async (c) => {
        const { entries, truncated } = await this.searchLimited(c, this.config.groupsDn, filter,
          ['entryUUID', 'cn', 'gidNumber'], 50);
        const items: GroupSummary[] = entries
          .map((e) => ({ id: first(e, 'entryuuid') ?? '', cn: first(e, 'cn') ?? '', gidNumber: num(first(e, 'gidnumber')) }))
          .sort((a, b) => a.cn.localeCompare(b.cn));
        return { items, truncated };
      }),
    );
  }

  /**
   * Un groupe et ses membres. Les membres viennent d'une recherche
   * `(memberOf=<dn du groupe>)` paginée, qui rend en une passe le nom et le
   * service de chacun (lire les DN de `member` un par un coûterait une
   * requête par membre).
   */
  async group(cn: string) {
    return this.timed(() =>
      this.asService(async (c): Promise<{ group?: GroupDetail }> => {
        const dn = `cn=${escapeDnValue(cn)},${this.config.groupsDn}`;
        const entry = await this.readEntry(c, dn, ['entryUUID', 'cn', 'gidNumber', 'member']);
        if (!entry) return {};
        const members = await this.searchPaged(c, this.config.peopleDn, escapeFilter`(memberOf=${dn})`, CARD_ATTRS);
        const group: GroupDetail = {
          id: first(entry, 'entryuuid') ?? '',
          dn,
          cn: first(entry, 'cn') ?? cn,
          gidNumber: num(first(entry, 'gidnumber')),
          memberCount: all(entry, 'member').length,
          members: members.map((e) => toCard(toPerson(e))).sort(byName),
        };
        return { group };
      }),
    );
  }

  /** RootDSE et volumétrie, comptée par recherches paginées. */
  async stats() {
    return this.timed(() =>
      this.asService(async (c) => {
        const root = await c.search('', { scope: 'base', filter: '(objectClass=*)', attributes: ['*', '+'] });
        const rootDse = root.searchEntries[0] ?? { dn: '' };
        const count = async (base: string, filter: string) => {
          const t = performance.now();
          const n = (await this.searchPaged(c, base, filter, ['1.1'])).length;
          return { count: n, ms: Math.round(performance.now() - t) };
        };
        return {
          url: this.config.LDAP_URL,
          baseDn: this.config.LDAP_BASE_DN,
          rootDse: {
            namingContexts: all(rootDse, 'namingcontexts'),
            supportedLDAPVersion: all(rootDse, 'supportedldapversion'),
            supportedControl: all(rootDse, 'supportedcontrol'),
          },
          users: await count(this.config.peopleDn, '(objectClass=inetOrgPerson)'),
          groups: await count(this.config.groupsDn, '(objectClass=groupOfNames)'),
          locked: await count(this.config.peopleDn, '(pwdAccountLockedTime=*)'),
        };
      }),
    );
  }

  // ---- plomberie ----------------------------------------------------

  private client(): Client {
    return new Client({ url: this.config.LDAP_URL, timeout: 10_000, connectTimeout: 3_000 });
  }

  private async asService<T>(fn: (c: Client) => Promise<T>): Promise<T> {
    const c = this.client();
    try {
      await c.bind(this.config.LDAP_BIND_DN, this.config.LDAP_BIND_PASSWORD);
      return await fn(c);
    } finally {
      await c.unbind().catch(() => undefined);
    }
  }

  private async timed<T extends object>(fn: () => Promise<T>): Promise<Timed<T>> {
    const t = performance.now();
    const result = await fn();
    return { ...result, ldapMs: Math.round(performance.now() - t) };
  }

  private async findOnePerson(c: Client, filter: string): Promise<Person | undefined> {
    const { searchEntries } = await c.search(this.config.peopleDn, { scope: 'one', filter, attributes: PERSON_ATTRS, sizeLimit: 2 });
    return searchEntries.length === 1 ? toPerson(searchEntries[0]) : undefined;
  }

  private async readEntry(c: Client, dn: string, attributes: string[]): Promise<Entry | undefined> {
    try {
      const { searchEntries } = await c.search(dn, { scope: 'base', filter: '(objectClass=*)', attributes });
      return searchEntries[0];
    } catch {
      return undefined; // noSuchObject
    }
  }

  /** Au plus `limit` entrées ; `truncated` dit s'il y en avait d'autres. */
  private async searchLimited(c: Client, base: string, filter: string, attributes: string[], limit: number) {
    const opts: SearchOptions = { scope: 'one', filter, attributes, sizeLimit: limit + 1 };
    const { searchEntries } = await c.search(base, opts);
    return { entries: searchEntries.slice(0, limit), truncated: searchEntries.length > limit };
  }

  /** Toutes les entrées, par pages de 500. */
  private async searchPaged(c: Client, base: string, filter: string, attributes: string[]): Promise<Entry[]> {
    const { searchEntries } = await c.search(base, { scope: 'one', filter, attributes, paged: { pageSize: 500 } });
    return searchEntries;
  }
}

// ---- conversion des entrées ------------------------------------------

/** Valeurs d'un attribut, nom insensible à la casse. */
function all(e: Entry, name: string): string[] {
  for (const [k, v] of Object.entries(e)) {
    if (k.toLowerCase() !== name) continue;
    const list = Array.isArray(v) ? v : [v];
    return list.map((x) => (Buffer.isBuffer(x) ? x.toString('utf8') : String(x)));
  }
  return [];
}

function first(e: Entry, name: string): string | undefined {
  return all(e, name)[0];
}

function num(v: string | undefined): number | undefined {
  return v === undefined ? undefined : Number(v);
}

/** Valeur du premier RDN : `uid=jean.dupont,ou=people,…` -> `jean.dupont`. */
export function rdnValue(dn: string): string {
  const m = /^[^=]+=((?:\\.|[^,\\])*)/.exec(dn);
  return m ? m[1].replace(/\\(.)/g, '$1') : dn;
}

/** Échappe une valeur de RDN (RFC 4514). */
export function escapeDnValue(v: string): string {
  return v.replace(/([,+"\\<>;=])/g, '\\$1').replace(/^([ #])/, '\\$1').replace(/ $/, '\\ ');
}

function toPerson(e: Entry): Person {
  const memberOf = all(e, 'memberof');
  return {
    id: first(e, 'entryuuid') ?? '',
    dn: e.dn,
    uid: first(e, 'uid') ?? rdnValue(e.dn),
    cn: first(e, 'cn') ?? '',
    givenName: first(e, 'givenname'),
    sn: first(e, 'sn'),
    displayName: first(e, 'displayname') ?? first(e, 'cn') ?? '',
    mail: first(e, 'mail'),
    employeeNumber: first(e, 'employeenumber'),
    department: first(e, 'departmentnumber'),
    managerDn: first(e, 'manager'),
    locked: all(e, 'pwdaccountlockedtime').length > 0,
    uidNumber: num(first(e, 'uidnumber')),
    gidNumber: num(first(e, 'gidnumber')),
    homeDirectory: first(e, 'homedirectory'),
    memberOf: memberOf.map((dn) => dn.toLowerCase()),
    groups: memberOf.map(rdnValue).sort(),
  };
}

function toCard(p: Person): PersonCard {
  return { id: p.id, uid: p.uid, displayName: p.displayName, mail: p.mail, department: p.department, locked: p.locked };
}

function byName(a: PersonCard, b: PersonCard): number {
  return a.displayName.localeCompare(b.displayName, 'fr');
}
