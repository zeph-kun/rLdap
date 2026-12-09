import Link from "next/link";
import { getMe } from "@/lib/api";
import { logout } from "../actions";

export default async function AppLayout({ children }: LayoutProps<"/">) {
  const me = await getMe();
  const nav = [
    { href: "/", label: "Mon profil" },
    { href: "/annuaire", label: "Annuaire" },
    { href: "/groupes", label: "Groupes" },
    ...(me.isAdmin ? [{ href: "/admin", label: "Administration" }] : []),
  ];
  return (
    <div className="min-h-screen">
      <header className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl items-center gap-6 px-6 py-3">
          <span className="font-semibold">Démo annuaire</span>
          <nav className="flex gap-4 text-sm">
            {nav.map((n) => (
              <Link key={n.href} href={n.href} className="text-slate-600 hover:text-indigo-700">
                {n.label}
              </Link>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-3 text-sm">
            <span className="text-slate-600">
              {me.person.displayName} <span className="font-mono text-xs text-slate-400">({me.person.uid})</span>
            </span>
            <form action={logout}>
              <button className="rounded-md border border-slate-300 px-2.5 py-1 text-xs hover:bg-slate-50">Déconnexion</button>
            </form>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl space-y-6 px-6 py-8">{children}</main>
    </div>
  );
}
