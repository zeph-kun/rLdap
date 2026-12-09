import { ForbiddenException, Injectable, ServiceUnavailableException, UnauthorizedException } from '@nestjs/common';
import { TokenService } from '@nestjs/authentication';
import { LdapService } from '../ldap/ldap.service.js';
import { PrismaService } from '../prisma.service.js';

@Injectable()
export class AuthService {
  constructor(
    private readonly ldap: LdapService,
    private readonly prisma: PrismaService,
    private readonly tokens: TokenService,
  ) {}

  /** Authentifie contre l'annuaire, trace la tentative, émet un jeton. */
  async login(login: string, password: string) {
    const { outcome, person, ldapMs } = await this.ldap.authenticate(login, password);

    if (outcome === 'SUCCESS' && person) {
      await this.prisma.appUser.upsert({
        where: { id: person.id },
        create: { id: person.id, uid: person.uid, displayName: person.displayName, loginCount: 1 },
        update: { uid: person.uid, displayName: person.displayName, lastLoginAt: new Date(), loginCount: { increment: 1 } },
      });
    }
    // Une tentative sur un compte que l'application n'a jamais vu garde
    // userId vide : la clé étrangère n'existe que pour les AppUser connus.
    const known = person ? await this.prisma.appUser.findUnique({ where: { id: person.id }, select: { id: true } }) : null;
    await this.prisma.loginEvent.create({ data: { login, outcome, ldapMs, userId: known?.id ?? null } });

    switch (outcome) {
      case 'SUCCESS': {
        const { accessToken, expiresIn } = await this.tokens.issue(person!.id, { method: 'password' });
        return { accessToken, expiresIn, ldapMs };
      }
      case 'NOT_IN_ACCESS_GROUP':
        throw new ForbiddenException("Votre compte n'est pas autorisé sur cette application.");
      case 'LDAP_UNAVAILABLE':
        throw new ServiceUnavailableException('Annuaire indisponible, réessayez plus tard.');
      default:
        // Même réponse pour un identifiant inconnu, un mauvais mot de passe
        // ou un compte désactivé : rien ne dit lequel. Le motif reste dans l'audit.
        throw new UnauthorizedException('Identifiant ou mot de passe incorrect.');
    }
  }

  recentLogins(userId: string) {
    return this.prisma.loginEvent.findMany({
      where: { userId },
      orderBy: { createdAt: 'desc' },
      take: 10,
      select: { id: true, outcome: true, ldapMs: true, createdAt: true },
    });
  }

  appUser(userId: string) {
    return this.prisma.appUser.findUnique({ where: { id: userId } });
  }
}
