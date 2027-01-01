program SolidQuickstart;

function handle_request: string;
var
  custom: string;
begin
  custom := getenv('GREETING');
  if custom <> '' then
    handle_request := custom
  else
    handle_request := 'Hello from Solid!';
end;

begin
  WriteLn(handle_request());
end.
