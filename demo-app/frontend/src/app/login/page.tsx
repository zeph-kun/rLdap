import { LoginForm } from "./login-form";

export default async function LoginPage({ searchParams }: PageProps<"/login">) {
  const { expired } = await searchParams;
  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      <div className="w-full max-w-sm space-y-6">
        <div>
          <h1 className="text-2xl font-semibold">Démo annuaire</h1>
          <p className="mt-1 text-sm text-slate-500">
            Connexion par bind LDAP sur <span className="font-mono">ou=people</span>.
          </p>
        </div>
        {expired && (
          <p className="rounded-lg bg-amber-50 p-3 text-sm text-amber-800 ring-1 ring-amber-200">
            Session terminée : jeton expiré, ou compte modifié dans l&apos;annuaire.
          </p>
        )}
        <LoginForm />
        <div className="rounded-lg border border-dashed border-slate-300 p-3 text-xs text-slate-600">
          <p className="font-medium">Jeu de démonstration</p>
          <p className="mt-1">
            Mot de passe commun : <span className="font-mono">Demo-2026!</span>
          </p>
          <ul className="mt-1 space-y-0.5 font-mono">
            <li>charles.roger : PDG</li>
            <li>adam.millet : DSI, accès administration</li>
            <li>adam.chevallier : compte désactivé</li>
          </ul>
        </div>
      </div>
    </main>
  );
}
