import Link from "next/link";
import type { ReactNode } from "react";
import type { LoginOutcome, PersonCard } from "@/lib/types";

export function Card({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
      <header className="mb-3 flex items-center justify-between gap-3">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{title}</h2>
        {aside}
      </header>
      {children}
    </section>
  );
}

/** Durée des opérations LDAP derrière l'écran : la preuve que la donnée vient de l'annuaire. */
export function LdapTiming({ ms, label = "LDAP" }: { ms: number; label?: string }) {
  return (
    <span className="rounded-full bg-emerald-50 px-2.5 py-0.5 font-mono text-xs text-emerald-700 ring-1 ring-emerald-200">
      {label} · {ms} ms
    </span>
  );
}

export function PersonLink({ p }: { p: PersonCard }) {
  return (
    <Link href={`/annuaire/${encodeURIComponent(p.uid)}`} className="font-medium text-indigo-700 hover:underline">
      {p.displayName}
    </Link>
  );
}

export function GroupChip({ cn }: { cn: string }) {
  return (
    <Link
      href={`/groupes/${encodeURIComponent(cn)}`}
      className="inline-block rounded-md bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700 hover:bg-indigo-50 hover:text-indigo-700"
    >
      {cn}
    </Link>
  );
}

export function LockedBadge() {
  return <span className="rounded bg-rose-50 px-1.5 py-0.5 text-xs font-medium text-rose-700 ring-1 ring-rose-200">désactivé</span>;
}

export function PeopleTable({ people }: { people: PersonCard[] }) {
  if (people.length === 0) return <p className="text-sm text-slate-500">Aucun résultat.</p>;
  return (
    <table className="w-full text-sm">
      <thead className="text-left text-xs uppercase text-slate-500">
        <tr>
          <th className="py-2 font-medium">Nom</th>
          <th className="py-2 font-medium">uid</th>
          <th className="py-2 font-medium">Mail</th>
          <th className="py-2 font-medium">Département</th>
        </tr>
      </thead>
      <tbody className="divide-y divide-slate-100">
        {people.map((p) => (
          <tr key={p.id}>
            <td className="py-1.5">
              <PersonLink p={p} /> {p.locked && <LockedBadge />}
            </td>
            <td className="py-1.5 font-mono text-xs text-slate-600">{p.uid}</td>
            <td className="py-1.5 text-slate-600">{p.mail}</td>
            <td className="py-1.5 text-slate-600">{p.department}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const OUTCOMES: Record<LoginOutcome, { label: string; tone: string }> = {
  SUCCESS: { label: "réussie", tone: "bg-emerald-50 text-emerald-700 ring-emerald-200" },
  INVALID_CREDENTIALS: { label: "mot de passe faux", tone: "bg-amber-50 text-amber-700 ring-amber-200" },
  UNKNOWN_USER: { label: "uid inconnu", tone: "bg-amber-50 text-amber-700 ring-amber-200" },
  ACCOUNT_LOCKED: { label: "compte désactivé", tone: "bg-rose-50 text-rose-700 ring-rose-200" },
  NOT_IN_ACCESS_GROUP: { label: "hors groupe d'accès", tone: "bg-rose-50 text-rose-700 ring-rose-200" },
  LDAP_UNAVAILABLE: { label: "annuaire injoignable", tone: "bg-slate-100 text-slate-700 ring-slate-300" },
};

export function OutcomeBadge({ outcome }: { outcome: LoginOutcome }) {
  const o = OUTCOMES[outcome];
  return <span className={`rounded px-1.5 py-0.5 text-xs font-medium ring-1 ${o.tone}`}>{o.label}</span>;
}

export const outcomeLabel = (o: LoginOutcome) => OUTCOMES[o].label;

export function formatDate(iso: string) {
  return new Date(iso).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" });
}
