-module(main).
-export([handle_request/0]).

handle_request() ->
    Custom = getenv("GREETING"),
    case Custom of
        "" -> "Hello from Solid!\n";
        _ -> Custom ++ "\n"
    end.
