import { describe, expect, it } from 'vitest';
import { escapeFilter } from 'ldapts';
import { escapeDnValue, rdnValue } from './ldap.service.js';

describe('DN', () => {
  it('lit la valeur du premier RDN', () => {
    expect(rdnValue('uid=jean.dupont,ou=people,dc=example,dc=org')).toBe('jean.dupont');
    expect(rdnValue('cn=R\\&D\\, Paris,ou=groups,dc=example,dc=org')).toBe('R&D, Paris');
  });

  it('échappe une valeur de RDN (RFC 4514)', () => {
    expect(escapeDnValue('R&D, Paris')).toBe('R&D\\, Paris');
    expect(escapeDnValue('#tag ')).toBe('\\#tag\\ ');
  });

  it("garde une saisie hostile comme valeur d'un filtre", () => {
    expect(escapeFilter`(uid=${'*)(uid=*'})`).toBe('(uid=\\2a\\29\\28uid=\\2a)');
  });
});
