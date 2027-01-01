module Main where

handleRequest :: String -> String
handleRequest _ =
  let custom = getenv "GREETING" in
  let name = httpQuery "name" in
  let hdr = httpHeader "x-test-header" in
  let body = httpBody "" in
  let greeting = (if custom /= "" then custom else (if name /= "" then "Hello, " ++ name ++ "!" else "Hello from Solid!")) in
  let withHdr = (if hdr /= "" then "X-Test-Header: " ++ hdr ++ "\n" else "") in
  let withBody = (if body /= "" then "Body: " ++ body ++ "\n" else "") in
  greeting ++ "\n" ++ withHdr ++ withBody

main :: IO ()
main = putStrLn (handleRequest "/")
