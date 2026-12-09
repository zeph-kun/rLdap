import { Injectable } from '@nestjs/common';
import { AuthenticationRegistry, JwtBearerProvider, type JwtClaims } from '@nestjs/authentication';
import { LdapService } from '../ldap/ldap.service.js';
import type { SessionUser } from './session-user.js';

/**
 * `Authorization: Bearer <jwt>` : le jeton ne porte que l'entryUUID (`sub`).
 * Les droits viennent de l'annuaire, relu à chaque requête : un compte
 * désactivé, ou retiré du groupe d'accès, perd l'accès à l'appel suivant,
 * sans attendre l'expiration du jeton.
 */
@Injectable()
export class LdapJwtProvider extends JwtBearerProvider<SessionUser> {
  constructor(private readonly ldap: LdapService, registry: AuthenticationRegistry) {
    super();
    registry.registerProvider(this);
  }

  protected async validate(claims: JwtClaims): Promise<SessionUser | null> {
    if (!claims.sub) return null;
    const person = await this.ldap.findPersonById(claims.sub);
    if (!person || !this.ldap.hasAccess(person)) return null;
    return { person, isAdmin: this.ldap.isAdmin(person) };
  }
}
