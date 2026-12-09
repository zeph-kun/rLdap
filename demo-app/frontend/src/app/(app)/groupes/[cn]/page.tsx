import { notFound } from "next/navigation";
import { api, ApiError } from "@/lib/api";
import type { GroupDetail } from "@/lib/types";
import { Card, LdapTiming, PeopleTable } from "@/components/ui";

const SHOWN = 300;

export default async function GroupPage({ params }: PageProps<"/groupes/[cn]">) {
  const { cn } = await params;
  let data: { group: GroupDetail; ldapMs: number };
  try {
    data = await api(`/directory/groups/${encodeURIComponent(decodeURIComponent(cn))}`);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) notFound();
    throw err;
  }
  const { group, ldapMs } = data;
  const consistent = group.memberCount === group.members.length;
  return (
    <>
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="font-mono text-2xl font-semibold">{group.cn}</h1>
        <LdapTiming ms={ldapMs} />
      </div>
      <Card title="Entrée LDAP">
        <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 font-mono text-xs">
          <dt className="text-slate-500">dn</dt>
          <dd>{group.dn}</dd>
          <dt className="text-slate-500">entryUUID</dt>
          <dd>{group.id}</dd>
          <dt className="text-slate-500">gidNumber</dt>
          <dd>{group.gidNumber}</dd>
          <dt className="text-slate-500">member</dt>
          <dd>{group.memberCount} valeur(s)</dd>
          <dt className="text-slate-500">(memberOf=dn)</dt>
          <dd>
            {group.members.length} entrée(s), recherche paginée{" "}
            <span className={consistent ? "text-emerald-700" : "text-rose-700"}>
              {consistent ? "✓ cohérent avec member" : "✗ écart avec member"}
            </span>
          </dd>
        </dl>
      </Card>
      <Card title={`Membres · ${group.members.length}`}>
        <PeopleTable people={group.members.slice(0, SHOWN)} />
        {group.members.length > SHOWN && (
          <p className="mt-3 text-xs text-slate-500">
            {SHOWN} premiers affichés sur {group.members.length}.
          </p>
        )}
      </Card>
    </>
  );
}
