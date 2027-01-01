export function handleRequest(method: string, path: string): string {
  const custom: string = process.env.GREETING ?? "";
  if (custom.length > 0) {
    return custom + "\n";
  }
  return "Hello from Solid!\n";
}
