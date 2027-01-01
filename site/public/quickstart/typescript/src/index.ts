export async function handleRequest(req: Request, res: Response): Promise<void> {
  const custom: string = process.env.GREETING ?? "";
  const name: string = req.query.get("name");
  res.headers.set("content-type", "text/plain; charset=utf-8");
  res.headers.set("x-solid-lang", "typescript");
  if (custom.length > 0) {
    res.write(custom + "\n");
    return;
  }
  if (name.length > 0) {
    res.write("Hello, " + name + "!\n");
    return;
  }
  res.write("Hello from Solid!\n");
}
