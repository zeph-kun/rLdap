import { z } from 'zod';

/** Configuration lue une fois au démarrage ; une variable invalide arrête le processus. */
const schema = z.object({
  PORT: z.coerce.number().int().default(3001),
  DATABASE_URL: z.string().min(1),
  LDAP_URL: z.string().min(1).default('ldap://127.0.0.1:1389'),
  LDAP_BASE_DN: z.string().min(1).default('dc=example,dc=org'),
  LDAP_BIND_DN: z.string().min(1).default('cn=readonly,dc=example,dc=org'),
  LDAP_BIND_PASSWORD: z.string().min(1),
  LDAP_ACCESS_GROUP: z.string().min(1),
  LDAP_ADMIN_GROUP: z.string().min(1),
  JWT_SECRET: z.string().min(32, 'JWT_SECRET : au moins 32 octets'),
});

export type AppConfig = z.infer<typeof schema> & {
  peopleDn: string;
  groupsDn: string;
};

export function loadConfig(): AppConfig {
  const parsed = schema.safeParse(process.env);
  if (!parsed.success) {
    const lines = parsed.error.issues.map((i) => `  ${i.path.join('.')} : ${i.message}`);
    throw new Error(`Configuration invalide :\n${lines.join('\n')}`);
  }
  const env = parsed.data;
  return { ...env, peopleDn: `ou=people,${env.LDAP_BASE_DN}`, groupsDn: `ou=groups,${env.LDAP_BASE_DN}` };
}

/** Jeton d'injection de la configuration. */
export const APP_CONFIG = Symbol('APP_CONFIG');
