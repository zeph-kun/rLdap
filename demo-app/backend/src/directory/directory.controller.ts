import { Controller, Get, NotFoundException, Param, Query } from '@nestjs/common';
import { z } from 'zod';
import { LdapService } from '../ldap/ldap.service.js';

const searchSchema = z.object({ q: z.string().max(100).default('') });
const nameSchema = z.string().min(1).max(200);

/** Lecture de l'annuaire, ouverte à tout utilisateur connecté. */
@Controller('directory')
export class DirectoryController {
  constructor(private readonly ldap: LdapService) {}

  @Get('people')
  people(@Query({ schema: searchSchema }) query: z.infer<typeof searchSchema>) {
    return this.ldap.searchPeople(query.q);
  }

  @Get('people/:uid')
  async person(@Param('uid', { schema: nameSchema }) uid: string) {
    const result = await this.ldap.profile(uid);
    if (!result.person) throw new NotFoundException(`Aucune personne « ${uid} ».`);
    return result;
  }

  @Get('groups')
  groups(@Query({ schema: searchSchema }) query: z.infer<typeof searchSchema>) {
    return this.ldap.searchGroups(query.q);
  }

  @Get('groups/:cn')
  async group(@Param('cn', { schema: nameSchema }) cn: string) {
    const result = await this.ldap.group(cn);
    if (!result.group) throw new NotFoundException(`Aucun groupe « ${cn} ».`);
    return result;
  }
}
