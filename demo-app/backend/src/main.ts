import { existsSync } from 'node:fs';
import { StandardSchemaValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';

// Avant l'import du module : sa configuration est lue au chargement.
if (existsSync('.env')) process.loadEnvFile('.env');
const { AppModule } = await import('./app.module.js');

const app = await NestFactory.create(AppModule);
app.useGlobalPipes(new StandardSchemaValidationPipe());
app.enableShutdownHooks();
// Le backend n'est appelé que par le serveur Next : écoute locale, pas de CORS.
await app.listen(process.env.PORT ?? 3001, '127.0.0.1');
