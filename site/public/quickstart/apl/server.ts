// Cross-language HTTP wrapper linked to calc.apl via `solid build --typescript server.ts --link apl:calc.apl`
declare function sum_iota(n: number): number;

export async function handleRequest(req: Request, res: Response): Promise<void> {
  const total: number = sum_iota(10);
  const custom: string = process.env.GREETING ?? "";
  const name: string = req.query.get("name");
  const testHeader: string = req.headers.get("x-test-header");
  const body: string = await req.text();

  let greeting: string = "Hello from Solid!";
  if (custom.length > 0) {
    greeting = custom;
  } else if (name.length > 0) {
    greeting = "Hello, " + name + "!";
  }

  let out: string = greeting + " (APL +/⍳10 = " + total + ")\n";
  if (testHeader.length > 0) {
    out = out + "X-Test-Header: " + testHeader + "\n";
  }
  if (body.length > 0) {
    out = out + "Body: " + body + "\n";
  }

  res.headers.set("content-type", "text/plain; charset=utf-8");
  res.write(out);
}
