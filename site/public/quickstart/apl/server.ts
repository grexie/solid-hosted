// Cross-language HTTP wrapper linked to calc.apl via `solid build --typescript server.ts --link apl:calc.apl`
declare function sum_iota(n: number): number;

export function handleRequest(): string {
  const total: number = sum_iota(10);
  return "Hello from Solid! (APL +/⍳10 = " + total + ")\n";
}
