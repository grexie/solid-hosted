function handle_request()
  local custom = getenv("GREETING")
  if custom ~= "" then
    return custom .. "\n"
  end
  return "Hello from Solid!\n"
end
