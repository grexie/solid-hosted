-module(main).
-export([handle_request/0]).

handle_request() ->
    Custom = getenv("GREETING"),
    Name = http_query("name"),
    Hdr = http_header("x-test-header"),
    Body = http_body(),
    Greeting = case Custom of
        "" ->
            case Name of
                "" -> "Hello from Solid!";
                _ -> "Hello, " ++ Name ++ "!"
            end;
        _ -> Custom
    end,
    WithHdr = case Hdr of
        "" -> "";
        _ -> "X-Test-Header: " ++ Hdr ++ "\n"
    end,
    WithBody = case Body of
        "" -> "";
        _ -> "Body: " ++ Body ++ "\n"
    end,
    Greeting ++ "\n" ++ WithHdr ++ WithBody.
