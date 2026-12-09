import type { Profile } from "@/lib/types";
import { Card, GroupChip, LdapTiming, LockedBadge, PeopleTable, PersonLink } from "./ui";

/** Familles de groupes du jeu de démonstration, par préfixe de cn. */
const FAMILIES: [string, string][] = [
  ["dept-", "Département"],
  ["site-", "Site"],
  ["equipe-", "Équipe"],
  ["app-", "Accès applicatifs"],
  ["projet-", "Projets"],
  ["gt-", "Groupes de travail"],
  ["liste-", "Listes de diffusion"],
];

function familyOf(cn: string) {
  return FAMILIES.find(([prefix]) => cn.startsWith(prefix))?.[1] ?? "Autres";
}

export function ProfileView({ profile }: { profile: Profile }) {
  const { person, chain, reports, ldapMs } = profile;
  const byFamily = new Map<string, string[]>();
  for (const cn of person.groups) {
    const f = familyOf(cn);
    byFamily.set(f, [...(byFamily.get(f) ?? []), cn]);
  }
  const families = [...FAMILIES.map(([, label]) => label), "Autres"].filter((f) => byFamily.has(f));

  const attrs: [string, string | number | undefined][] = [
    ["dn", person.dn],
    ["entryUUID", person.id],
    ["uid", person.uid],
    ["cn", person.cn],
    ["givenName", person.givenName],
    ["sn", person.sn],
    ["mail", person.mail],
    ["employeeNumber", person.employeeNumber],
    ["departmentNumber", person.department],
    ["manager", person.managerDn],
    ["uidNumber / gidNumber", person.uidNumber !== undefined ? `${person.uidNumber} / ${person.gidNumber}` : undefined],
    ["homeDirectory", person.homeDirectory],
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-semibold">{person.displayName}</h1>
        {person.locked && <LockedBadge />}
        <LdapTiming ms={ldapMs} />
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="Entrée LDAP">
          <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
            {attrs
              .filter(([, v]) => v !== undefined)
              .map(([k, v]) => (
                <div key={k} className="contents">
                  <dt className="font-mono text-xs leading-6 text-slate-500">{k}</dt>
                  <dd className="break-all font-mono text-xs leading-6">{v}</dd>
                </div>
              ))}
          </dl>
        </Card>

        <Card title="Ligne hiérarchique (attribut manager)">
          {chain.length === 0 ? (
            <p className="text-sm text-slate-500">Sommet de l&apos;organigramme : pas de manager.</p>
          ) : (
            <ol className="space-y-1 text-sm">
              {[...chain].reverse().map((p, i) => (
                <li key={p.id} style={{ paddingLeft: `${i * 1}rem` }}>
                  <span className="text-slate-400">└ </span>
                  <PersonLink p={p} /> <span className="text-slate-500">· {p.department}</span>
                </li>
              ))}
              <li style={{ paddingLeft: `${chain.length}rem` }} className="font-semibold">
                <span className="font-normal text-slate-400">└ </span>
                {person.displayName}
              </li>
            </ol>
          )}
        </Card>
      </div>

      <Card title={`Groupes (memberOf) · ${person.groups.length}`}>
        <div className="space-y-3">
          {families.map((f) => (
            <div key={f}>
              <p className="mb-1 text-xs font-medium text-slate-500">{f}</p>
              <div className="flex flex-wrap gap-1.5">
                {byFamily.get(f)!.map((cn) => (
                  <GroupChip key={cn} cn={cn} />
                ))}
              </div>
            </div>
          ))}
        </div>
      </Card>

      <Card title={`Collaborateurs directs (manager=dn) · ${reports.length}`}>
        <PeopleTable people={reports} />
      </Card>
    </div>
  );
}
