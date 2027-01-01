// Cross-language HTTP wrapper linked to rules.pl via `solid build --typescript server.ts --link prolog:rules.pl`
declare function fib(n: number): number;

export function handleRequest(): string {
  const result: number = fib(10);
  return "Hello from Solid! (Prolog fib(10) = " + result + ")\n";
}
