module Main where

handleRequest :: String -> String
handleRequest _ =
  let custom = getenv "GREETING"
  in if custom /= "" then custom ++ "\n" else "Hello from Solid!\n"

main :: IO ()
main = putStrLn (handleRequest "/")
