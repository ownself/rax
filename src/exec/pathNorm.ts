import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_MAX_READ_LINES = 500;
export const DEFAULT_MAX_READ_BYTES = 64 * 1024;
export const DEFAULT_MAX_SHELL_BYTES = 64 * 1024;

export class WorkspacePathError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
    this.name = 'WorkspacePathError';
  }
}

export function normalizeSeparators(input: string): string {
  // On POSIX, convert accidental Windows backslashes in relative paths; on Windows, path.resolve handles both.
  if (process.platform !== 'win32') {
    return input.replace(/\\/g, '/');
  }
  return input;
}

export function expandTilde(input: string, homeDir = os.homedir()): string {
  if (input === '~') return homeDir;
  if (input.startsWith('~/') || input.startsWith('~\\')) {
    return path.join(homeDir, input.slice(2));
  }
  return input;
}

/**
 * Resolves symlinks for an existing path, or for the deepest existing ancestor
 * combined with the remaining non-existent path segments.
 */
export function realPathOrAncestor(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  const missingSegments: string[] = [];
  let cursor = resolved;

  while (true) {
    try {
      const real = fs.realpathSync(cursor);
      return missingSegments.length === 0 ? real : path.join(real, ...missingSegments.reverse());
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'ENOENT' && code !== 'ENOTDIR') {
        return resolved;
      }
      const parent = path.dirname(cursor);
      if (parent === cursor) return resolved;
      missingSegments.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

export function isPathInside(rootReal: string, targetReal: string): boolean {
  const normRoot = process.platform === 'win32' ? rootReal.toLowerCase() : rootReal;
  const normTarget = process.platform === 'win32' ? targetReal.toLowerCase() : targetReal;
  if (normTarget === normRoot) return true;
  const rel = path.relative(normRoot, normTarget);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/**
 * Resolves a user/model-supplied path against the workspace root.
 * Accepts workspace-relative paths or absolute paths.
 */
export function resolveWorkspacePath(workspaceRoot: string, inputPath: string): { resolved: string; real: string } {
  if (!inputPath || !inputPath.trim()) {
    const realRoot = realPathOrAncestor(workspaceRoot);
    return { resolved: realRoot, real: realRoot };
  }
  const normalized = normalizeSeparators(expandTilde(inputPath.trim()));
  const candidate = path.isAbsolute(normalized)
    ? path.resolve(normalized)
    : path.resolve(workspaceRoot, normalized);
  return {
    resolved: candidate,
    real: realPathOrAncestor(candidate),
  };
}

export function toDisplayPath(workspaceRoot: string, absPath: string): string {
  const rel = path.relative(workspaceRoot, absPath);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return rel.replace(/\\/g, '/');
  }
  return absPath.replace(/\\/g, '/');
}

export function truncateOutput(
  text: string,
  maxBytes = DEFAULT_MAX_SHELL_BYTES,
): { text: string; truncated: boolean } {
  const buf = Buffer.from(text, 'utf8');
  if (buf.byteLength <= maxBytes) {
    return { text, truncated: false };
  }
  const headBytes = Math.floor(maxBytes * 0.7);
  const tailBytes = maxBytes - headBytes;
  const head = buf.subarray(0, headBytes).toString('utf8');
  const tail = buf.subarray(buf.byteLength - tailBytes).toString('utf8');
  const omitted = buf.byteLength - maxBytes;
  return {
    text: `${head}\n\n... [output truncated: ${omitted} bytes omitted] ...\n\n${tail}`,
    truncated: true,
  };
}
