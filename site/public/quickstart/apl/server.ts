// Cross-language HTTP wrapper linked to calc.apl via `solid build --typescript server.ts --link apl:calc.apl`
declare function sum_iota(n: number): number;

export function handleRequest(): string {
  const total: number = sum_iota(10);
  const custom: string = process.env.GREETING ?? "";
  const greeting: string = custom.length > 0 ? custom : "Hello from Solid!";
  return greeting + " (APL +/⍳10 = " + total + ")\n";
}
