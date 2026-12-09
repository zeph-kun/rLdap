import { Controller, ForbiddenException, Get } from '@nestjs/common';
import { CurrentUser } from '@nestjs/authentication';
import { LdapService } from '../ldap/ldap.service.js';
import { PrismaService } from '../prisma.service.js';
import type { SessionUser } from '../auth/session-user.js';

/** Réservé aux membres du groupe LDAP d'administration (LDAP_ADMIN_GROUP). */
@Controller('admin')
export class AdminController {
  constructor(private readonly ldap: LdapService, private readonly prisma: PrismaService) {}

  @Get('logins')
  async logins(@CurrentUser() user: SessionUser) {
    assertAdmin(user);
    const [events, byOutcome, users] = await Promise.all([
      this.prisma.loginEvent.findMany({
        orderBy: { createdAt: 'desc' },
        take: 100,
        include: { user: { select: { uid: true, displayName: true } } },
      }),
      this.prisma.loginEvent.groupBy({ by: ['outcome'], _count: { _all: true } }),
      this.prisma.appUser.count(),
    ]);
    return {
      events,
      byOutcome: Object.fromEntries(byOutcome.map((r) => [r.outcome, r._count._all])),
      knownUsers: users,
    };
  }

  @Get('ldap')
  ldapStats(@CurrentUser() user: SessionUser) {
    assertAdmin(user);
    return this.ldap.stats();
  }
}

function assertAdmin(user: SessionUser) {
  if (!user.isAdmin) throw new ForbiddenException("Réservé au groupe d'administration.");
}
