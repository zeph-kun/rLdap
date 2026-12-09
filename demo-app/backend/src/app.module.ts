import { Module } from '@nestjs/common';
import { AuthenticationModule } from '@nestjs/authentication';
import { APP_CONFIG, loadConfig } from './config.js';
import { PrismaService } from './prisma.service.js';
import { LdapService } from './ldap/ldap.service.js';
import { AuthController } from './auth/auth.controller.js';
import { AuthService } from './auth/auth.service.js';
import { LdapJwtProvider } from './auth/ldap-jwt.provider.js';
import { DirectoryController } from './directory/directory.controller.js';
import { AdminController } from './admin/admin.controller.js';
import { HealthController } from './health.controller.js';

const config = loadConfig();

@Module({
  imports: [
    // Garde globale : toute route exige un jeton, sauf celles marquées @Public().
    AuthenticationModule.forRoot({
      accessToken: { key: config.JWT_SECRET, ttl: '1h' },
      refreshToken: false,
    }),
  ],
  controllers: [AuthController, DirectoryController, AdminController, HealthController],
  providers: [
    { provide: APP_CONFIG, useValue: config },
    PrismaService,
    LdapService,
    AuthService,
    LdapJwtProvider,
  ],
})
export class AppModule {}
