import { api } from "@/lib/api";
import type { GroupSummary, SearchResult } from "@/lib/types";
import { Card, GroupChip, LdapTiming } from "@/components/ui";

export default async function Groupes({ searchParams }: PageProps<"/groupes">) {
  const { q = "" } = await searchParams;
  const query = typeof q === "string" ? q : "";
  const result = await api<SearchResult<GroupSummary>>(`/directory/groups?q=${encodeURIComponent(query)}`);
  return (
    <>
      <h1 className="text-2xl font-semibold">Groupes</h1>
      <form className="flex gap-2">
        <input
          name="q"
          defaultValue={query}
          placeholder="cn (ex. dept-, app-gitlab, projet-orion)"
          className="w-full max-w-lg rounded-md border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
        />
        <button className="rounded-md bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700">Chercher</button>
      </form>
      <Card
        title={`${result.items.length}${result.truncated ? "+" : ""} groupe(s)`}
        aside={<LdapTiming ms={result.ldapMs} />}
      >
        <p className="mb-3 font-mono text-xs text-slate-500">{query ? `(cn=*${query}*)` : "(cn=*)"} · sizeLimit 50</p>
        <div className="flex flex-wrap gap-1.5">
          {result.items.map((g) => (
            <GroupChip key={g.id} cn={g.cn} />
          ))}
        </div>
        {result.truncated && <p className="mt-3 text-xs text-slate-500">Plus de 50 résultats : affinez la recherche.</p>}
      </Card>
    </>
  );
}
