program SolidQuickstart;

function handle_request: string;
var
  custom, qname, hdr, body, greeting, res: string;
begin
  custom := getenv('GREETING');
  qname := http_query('name');
  hdr := http_header('x-test-header');
  body := http_body();

  if custom <> '' then
    greeting := custom
  else if qname <> '' then
    greeting := 'Hello, ' + qname + '!'
  else
    greeting := 'Hello from Solid!';

  res := greeting + chr(10);
  if hdr <> '' then
    res := res + 'X-Test-Header: ' + hdr + chr(10);
  if body <> '' then
    res := res + 'Body: ' + body + chr(10);
  handle_request := res;
end;

begin
  WriteLn(handle_request());
end.
