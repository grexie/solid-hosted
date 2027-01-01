program SolidQuickstart;

function handle_request: string;
begin
  handle_request := 'Hello from Solid!';
end;

begin
  WriteLn(handle_request());
end.
