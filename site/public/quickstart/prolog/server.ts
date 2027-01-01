// Cross-language HTTP wrapper linked to rules.pl via `solid build --typescript server.ts --link prolog:rules.pl`
declare function fib(n: number): number;

export function handleRequest(): string {
  const result: number = fib(10);
  const custom: string = process.env.GREETING ?? "";
  const greeting: string = custom.length > 0 ? custom : "Hello from Solid!";
  return greeting + " (Prolog fib(10) = " + result + ")\n";
}
