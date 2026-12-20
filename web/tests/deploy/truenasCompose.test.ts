import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const repoRoot = resolve(import.meta.dirname, '../../..');
const composePath = resolve(repoRoot, 'deploy/compose/docker-compose.truenas.yml');
const envPath = resolve(repoRoot, 'deploy/compose/.env.truenas.example');

describe('TrueNAS compose hardening (Caddy-free, deferred TLS)', () => {
  const compose = readFileSync(composePath, 'utf8');
  const envExample = readFileSync(envPath, 'utf8');

  it('contains no Caddy service, volume, mount, or reference', () => {
    expect(compose.toLowerCase()).not.toContain('caddy');
  });

  it('binds loopback/private by default and defines an internal bridge network', () => {
    expect(compose).toContain('${FILEX_BIND_ADDR:-127.0.0.1:5212}:5212');
    expect(compose).toMatch(/networks:\s*\n\s*-\s*filex-internal/);
    expect(compose).toMatch(/filex-internal:\s*\n\s*driver:\s*bridge/);
  });

  it('keeps unused protocols and plugin runtimes disabled and enforces vault/SMB guards', () => {
    for (const flag of [
      'FILEX_REQUIRE_SECRET_KEY: "true"',
      'FILEX_SMB_PER_USER: "true"',
      'FILEX_S3: "0"',
      'FILEX_DAV: "0"',
      'FILEX_SFTP: "0"',
      'FILEX_FTPS: "0"',
      'FILEX_NFS: "0"',
      'FILEX_PLUGINS_DISABLED: "1"',
      'FILEX_APP_PLUGINS_DISABLED: "1"',
      'FILEX_COEDIT: "0"',
    ]) {
      expect(compose).toContain(flag);
    }
  });

  it('defaults .env.truenas.example to loopback and documents deferred TLS, HSTS, and CSP', () => {
    expect(envExample).toContain('FILEX_BIND_ADDR=127.0.0.1:5212');
    expect(envExample).toContain('FILEX_PUBLIC_URL=http://127.0.0.1:5212');
    expect(envExample).toContain('FILEX_TRUSTED_PROXIES=loopback');
    expect(envExample).toContain('Deferred TLS / HSTS / CSP');
    expect(envExample).toContain('Strict-Transport-Security');
    expect(envExample).toContain('Content-Security-Policy-Report-Only');
  });
});
