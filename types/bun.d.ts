// Minimal ambient types for the few Bun APIs this repo uses, so `tsc` needs no extra install.
// Delete this file if you add `@types/bun` as a dev dependency.

declare const process: { env: Record<string, string | undefined>; exit(code?: number): never };

declare namespace Bun {
  interface Server {
    readonly port: number;
    requestIP(request: Request): { address: string; family: string; port: number } | null;
    stop(closeActiveConnections?: boolean): void;
  }
  function serve(options: {
    port?: number;
    hostname?: string;
    fetch(request: Request, server: Server): Response | Promise<Response>;
  }): Server;
  function file(path: string): { text(): Promise<string> };
  function sleep(ms: number): Promise<void>;
}

declare module "bun:test" {
  type Fn = () => void | Promise<void>;
  interface Matchers {
    readonly not: Matchers;
    readonly rejects: Matchers;
    toBe(expected: unknown): void;
    toEqual(expected: unknown): void;
    toContain(expected: unknown): void;
    toMatch(expected: RegExp | string): void;
    toBeNull(): void;
    toThrow(expected?: RegExp | string): void;
  }
  type Describe = (name: string, fn: () => void) => void;
  export const describe: Describe & { skipIf(condition: boolean): Describe };
  export function test(name: string, fn: Fn, timeoutMs?: number): void;
  export function expect(actual: unknown): Matchers;
  export function beforeAll(fn: Fn): void;
  export function afterAll(fn: Fn): void;
}
