import { api, ApiError, getMe } from "@/lib/api";
import type { LdapStats, LoginAudit, LoginOutcome } from "@/lib/types";
import { Card, formatDate, LdapTiming, OutcomeBadge, outcomeLabel } from "@/components/ui";

export default async function AdminPage() {
  const me = await getMe();
  if (!me.isAdmin) {
    return (
      <Card title="Administration">
        <p className="text-sm">
          Réservé aux membres du groupe d&apos;administration LDAP. Vos groupes actuels ne vous y donnent pas accès.
        </p>
      </Card>
    );
  }
  let stats: LdapStats, audit: LoginAudit;
  try {
    [stats, audit] = await Promise.all([api<LdapStats>("/admin/ldap"), api<LoginAudit>("/admin/logins")]);
  } catch (err) {
    // Retiré du groupe entre le rendu du menu et cet appel.
    if (err instanceof ApiError && err.status === 403) return <p className="text-sm">{err.message}</p>;
    throw err;
  }
  return (
    <>
      <div className="flex items-center gap-3">
        <h1 className="text-2xl font-semibold">Administration</h1>
        <LdapTiming ms={stats.ldapMs} label="stats LDAP" />
      </div>

      <div className="grid gap-6 md:grid-cols-3">
        {[
          { label: "Utilisateurs", s: stats.users, filter: "(objectClass=inetOrgPerson)" },
          { label: "Groupes", s: stats.groups, filter: "(objectClass=groupOfNames)" },
          { label: "Comptes désactivés", s: stats.locked, filter: "(pwdAccountLockedTime=*)" },
        ].map(({ label, s, filter }) => (
          <Card key={label} title={label} aside={<LdapTiming ms={s.ms} />}>
            <p className="text-3xl font-semibold tabular-nums">{s.count.toLocaleString("fr-FR")}</p>
            <p className="mt-1 font-mono text-xs text-slate-500">{filter} · paginé</p>
          </Card>
        ))}
      </div>

      <Card title="RootDSE">
        <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 font-mono text-xs">
          <dt className="text-slate-500">serveur</dt>
          <dd>{stats.url}</dd>
          <dt className="text-slate-500">namingContexts</dt>
          <dd>{stats.rootDse.namingContexts.join(", ")}</dd>
          <dt className="text-slate-500">supportedLDAPVersion</dt>
          <dd>{stats.rootDse.supportedLDAPVersion.join(", ")}</dd>
          <dt className="text-slate-500">supportedControl</dt>
          <dd>
            {stats.rootDse.supportedControl
              .map((c) => (c === "1.2.840.113556.1.4.319" ? `${c} (pagedResults)` : c))
              .join(", ")}
          </dd>
        </dl>
      </Card>

      <Card title={`Audit des connexions (base de l'application) · ${audit.knownUsers} utilisateur(s) connu(s)`}>
        <div className="mb-4 flex flex-wrap gap-3 text-sm">
          {(Object.entries(audit.byOutcome) as [LoginOutcome, number][]).map(([o, n]) => (
            <span key={o} className="rounded-md bg-slate-100 px-2 py-1">
              {outcomeLabel(o)} : <span className="font-semibold tabular-nums">{n}</span>
            </span>
          ))}
        </div>
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-slate-500">
            <tr>
              <th className="py-2 font-medium">Date</th>
              <th className="py-2 font-medium">Identifiant saisi</th>
              <th className="py-2 font-medium">Résultat</th>
              <th className="py-2 text-right font-medium">LDAP</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {audit.events.map((e) => (
              <tr key={e.id}>
                <td className="py-1.5 text-slate-600">{formatDate(e.createdAt)}</td>
                <td className="py-1.5 font-mono text-xs">{e.login}</td>
                <td className="py-1.5">
                  <OutcomeBadge outcome={e.outcome} />
                </td>
                <td className="py-1.5 text-right font-mono text-xs text-slate-500">{e.ldapMs} ms</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </>
  );
}
