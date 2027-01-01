module Main where

handleRequest :: String -> String
handleRequest _ = "Hello from Solid!\n"

main :: IO ()
main = putStrLn (handleRequest "/")
