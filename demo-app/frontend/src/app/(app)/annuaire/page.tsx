import { api } from "@/lib/api";
import type { PersonCard, SearchResult } from "@/lib/types";
import { Card, LdapTiming, PeopleTable } from "@/components/ui";

export default async function Annuaire({ searchParams }: PageProps<"/annuaire">) {
  const { q = "" } = await searchParams;
  const query = typeof q === "string" ? q : "";
  const result = await api<SearchResult<PersonCard>>(`/directory/people?q=${encodeURIComponent(query)}`);
  return (
    <>
      <h1 className="text-2xl font-semibold">Annuaire</h1>
      <form className="flex gap-2">
        <input
          name="q"
          defaultValue={query}
          placeholder="Nom, uid ou mail (ex. martin, lea., @example.org)"
          className="w-full max-w-lg rounded-md border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none"
        />
        <button className="rounded-md bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700">Chercher</button>
      </form>
      <Card
        title={`${result.items.length}${result.truncated ? "+" : ""} personne(s)`}
        aside={<LdapTiming ms={result.ldapMs} />}
      >
        <p className="mb-3 font-mono text-xs text-slate-500">
          {query ? `(|(uid=*${query}*)(cn=*${query}*)(mail=*${query}*))` : "(uid=*)"} · sizeLimit 50
        </p>
        <PeopleTable people={result.items} />
        {result.truncated && <p className="mt-3 text-xs text-slate-500">Plus de 50 résultats : affinez la recherche.</p>}
      </Card>
    </>
  );
}
