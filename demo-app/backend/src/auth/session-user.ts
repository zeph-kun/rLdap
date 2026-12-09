import type { Person } from '../ldap/ldap.types.js';

/** L'utilisateur d'une requête, relu dans l'annuaire à chaque appel. */
export interface SessionUser {
  person: Person;
  isAdmin: boolean;
}

declare module '@nestjs/authentication' {
  interface AuthenticationTypes {
    user: SessionUser;
    // Pas de jetons de rafraîchissement : à l'expiration, on se reconnecte.
    refreshTokens: false;
  }
}
