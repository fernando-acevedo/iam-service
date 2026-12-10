#!/usr/bin/env node
// Genera una clave RSA 2048 (PEM PKCS#8) y la guarda en user-secrets de src/Iam.Api sin imprimirla.
// Uso: node tools/new-signing-key.mjs [--index 0] [--kid <kid>] [--inactive]
//   Primera vez:  node tools/new-signing-key.mjs
//   Rotación:     node tools/new-signing-key.mjs --index 1   (y dejar la vieja con Active=false vía user-secrets)
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const args = process.argv.slice(2);
const opt = (name, def) => (args.includes(name) ? args[args.indexOf(name) + 1] : def);
const index = Number(opt('--index', '0'));
const kid = opt('--kid', `iam-${new Date().toISOString().slice(0, 10)}-${randomUUID().slice(0, 8)}`);
const active = !args.includes('--inactive');
const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'Iam.Api');

const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });

// Se pasa por stdin (JSON) para que la clave no aparezca en la línea de comandos.
const payload = JSON.stringify({
  [`Jwt:SigningKeys:${index}:Kid`]: kid,
  [`Jwt:SigningKeys:${index}:PrivateKeyPem`]: pem,
  [`Jwt:SigningKeys:${index}:Active`]: String(active),
});
const r = spawnSync('dotnet', ['user-secrets', 'set', '--project', project], {
  input: payload,
  encoding: 'utf8',
  shell: false,
});
if (r.status !== 0) {
  console.error(r.stderr || r.stdout);
  process.exit(r.status ?? 1);
}
console.log(`Clave guardada en user-secrets (Jwt:SigningKeys:${index}, kid=${kid}, active=${active}). No se imprimió el PEM.`);
