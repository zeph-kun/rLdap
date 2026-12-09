import { Body, Controller, Get, HttpCode, Post } from '@nestjs/common';
import { CurrentUser, Public } from '@nestjs/authentication';
import { z } from 'zod';
import { AuthService } from './auth.service.js';
import type { SessionUser } from './session-user.js';

const loginSchema = z.object({
  login: z.string().trim().min(1).max(128),
  password: z.string().min(1).max(1024),
});

@Controller('auth')
export class AuthController {
  constructor(private readonly auth: AuthService) {}

  @Public()
  @Post('login')
  @HttpCode(200)
  login(@Body({ schema: loginSchema }) body: z.infer<typeof loginSchema>) {
    return this.auth.login(body.login, body.password);
  }

  /** L'utilisateur courant, tel que l'annuaire le voit maintenant, et son historique local. */
  @Get('me')
  async me(@CurrentUser() user: SessionUser) {
    const [appUser, logins] = await Promise.all([
      this.auth.appUser(user.person.id),
      this.auth.recentLogins(user.person.id),
    ]);
    return { person: user.person, isAdmin: user.isAdmin, appUser, logins };
  }
}
