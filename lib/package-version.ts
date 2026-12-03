/**
 * Version of the installed `network-ai` package, read from its package.json
 * (works from source and from `dist/`), for MCP `serverInfo`, `clientInfo`,
 * and CLI banners.
 *
 * @module PackageVersion
 */

function readVersion(): string {
  for (const rel of ['../package.json', '../../package.json']) {
    try {
      const pkg = require(rel) as { name?: unknown; version?: unknown };
      if (pkg.name === 'network-ai' && typeof pkg.version === 'string') return pkg.version;
    } catch {
      // Try the next location.
    }
  }
  return '0.0.0';
}

/** The `network-ai` package version (`'0.0.0'` if its package.json cannot be found). */
export const PACKAGE_VERSION: string = readVersion();
