import os from 'node:os';
import path from 'node:path';

import { isPathInside, realPathOrAncestor } from './pathNorm.ts';

export interface GateDecision {
  allowed: boolean;
  reason?: string;
}

export interface ExecutorGateOptions {
  workspaceRoot: string;
  allowOutside?: boolean;
  homeDir?: string;
}

const SENSITIVE_DIR_PATTERNS: readonly RegExp[] = [
  /(?:^|[\\/])\.ssh(?:$|[\\/])/i,
  /(?:^|[\\/])\.aws(?:$|[\\/])/i,
  /(?:^|[\\/])\.gnupg(?:$|[\\/])/i,
  /(?:^|[\\/])\.kube(?:$|[\\/])/i,
  /(?:^|[\\/])\.docker(?:$|[\\/])config\.json$/i,
  /(?:^|[\\/])\.rax(?:$|[\\/])/i,
  /(?:^|[\\/])var[\\/]run[\\/]tailscale(?:$|[\\/])/i,
  /(?:^|[\\/])etc[\\/]shadow$/i,
];

const SENSITIVE_FILE_PATTERNS: readonly RegExp[] = [
  /(?:^|[\\/])(?:auth|\.credentials)\.json$/i,
  /(?:^|[\\/])\.netrc$/i,
  /(?:^|[\\/])\.npmrc$/i,
  /(?:^|[\\/])\.pypirc$/i,
  /(?:^|[\\/])id_(?:rsa|dsa|ecdsa|ed25519)$/i,
];

const NON_SECRET_ALLOW_PATTERNS: readonly RegExp[] = [
  /\.pub$/i,
  /\.env\.(?:example|sample|template)$/i,
];

const LITERAL_SECRET_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{36}|AIza[0-9A-Za-z_-]{35}|(?:AKIA|ASIA)[0-9A-Z]{16})\b/,
  /\bsk-(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{32,}/,
];

const BLOCKED_COMMAND_PATTERNS: ReadonlyArray<{ pattern: RegExp; reason: string }> = [
  {
    pattern: /\bgit\s+(?:-[^\s]+\s+)*credential(?:-[a-z0-9-]+)?\b/i,
    reason: 'blocked credential extraction via git credential',
  },
  {
    pattern: /(?:^|[\s'"=:(])(?:~|\$HOME|%USERPROFILE%)?[\\/]\.(?:ssh|aws|gnupg|kube|rax)(?:[\\/\s'"]|$)/i,
    reason: 'blocked command referencing sensitive credential directory',
  },
  {
    pattern: /\/var\/run\/tailscale\b|\btailscale\s+status\b/i,
    reason: 'blocked command accessing Tailscale socket or topology',
  },
];

export function isSensitivePath(targetPath: string, homeDir = os.homedir()): boolean {
  const normalized = targetPath.replace(/\\/g, '/');
  if (NON_SECRET_ALLOW_PATTERNS.some((p) => p.test(normalized))) {
    return false;
  }
  if (SENSITIVE_DIR_PATTERNS.some((p) => p.test(normalized))) {
    return true;
  }
  if (SENSITIVE_FILE_PATTERNS.some((p) => p.test(normalized))) {
    return true;
  }

  // Also explicitly block sensitive subdirectories under the real homeDir
  const realHome = realPathOrAncestor(homeDir);
  const realTarget = realPathOrAncestor(targetPath);
  for (const dir of ['.ssh', '.aws', '.gnupg', '.kube', '.rax']) {
    if (isPathInside(path.join(realHome, dir), realTarget)) {
      return true;
    }
  }
  return false;
}

export function containsLiteralSecret(text: string): boolean {
  return LITERAL_SECRET_PATTERNS.some((p) => p.test(text));
}

export class ExecutorGate {
  readonly workspaceRealRoot: string;
  readonly allowOutside: boolean;
  readonly homeDir: string;

  constructor(options: ExecutorGateOptions) {
    this.workspaceRealRoot = realPathOrAncestor(options.workspaceRoot);
    this.allowOutside = options.allowOutside ?? false;
    this.homeDir = options.homeDir ?? os.homedir();
  }

  checkPath(kind: 'read' | 'write', realTargetPath: string): GateDecision {
    if (isSensitivePath(realTargetPath, this.homeDir)) {
      return {
        allowed: false,
        reason: `access denied (${kind}): "${realTargetPath}" matches sensitive credential path policy`,
      };
    }
    if (!this.allowOutside && !isPathInside(this.workspaceRealRoot, realTargetPath)) {
      return {
        allowed: false,
        reason: `access denied (${kind}): "${realTargetPath}" is outside workspace "${this.workspaceRealRoot}"`,
      };
    }
    return { allowed: true };
  }

  checkExec(command: string, realCwd: string): GateDecision {
    if (!this.allowOutside && !isPathInside(this.workspaceRealRoot, realCwd)) {
      return {
        allowed: false,
        reason: `exec denied: cwd "${realCwd}" is outside workspace "${this.workspaceRealRoot}"`,
      };
    }
    if (containsLiteralSecret(command)) {
      return {
        allowed: false,
        reason: 'exec denied: command contains a literal secret or private key pattern',
      };
    }
    for (const rule of BLOCKED_COMMAND_PATTERNS) {
      if (rule.pattern.test(command)) {
        return { allowed: false, reason: `exec denied: ${rule.reason}` };
      }
    }
    return { allowed: true };
  }
}
