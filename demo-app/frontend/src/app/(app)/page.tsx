import { api, getMe } from "@/lib/api";
import type { Profile } from "@/lib/types";
import { ProfileView } from "@/components/profile-view";
import { Card, formatDate, OutcomeBadge } from "@/components/ui";

export default async function Dashboard() {
  const me = await getMe();
  const profile = await api<Profile>(`/directory/people/${encodeURIComponent(me.person.uid)}`);
  return (
    <>
      <div className="grid gap-6 md:grid-cols-3">
        <Card title="Rôle dans l'application">
          <p className="text-sm">
            {me.isAdmin ? "Administrateur" : "Utilisateur"}
            <span className="block text-xs text-slate-500">déduit des groupes LDAP à chaque requête</span>
          </p>
        </Card>
        <Card title="Base de l'application (Prisma)">
          {me.appUser && (
            <p className="text-sm">
              {me.appUser.loginCount} connexion(s)
              <span className="block text-xs text-slate-500">première le {formatDate(me.appUser.firstLoginAt)}</span>
            </p>
          )}
        </Card>
        <Card title="Mes dernières connexions">
          <ul className="space-y-1 text-xs">
            {me.logins.slice(0, 4).map((l) => (
              <li key={l.id} className="flex items-center justify-between gap-2">
                <span>{formatDate(l.createdAt)}</span>
                <span className="flex items-center gap-2">
                  <span className="font-mono text-slate-500">{l.ldapMs} ms</span>
                  <OutcomeBadge outcome={l.outcome} />
                </span>
              </li>
            ))}
          </ul>
        </Card>
      </div>
      <ProfileView profile={profile} />
    </>
  );
}
