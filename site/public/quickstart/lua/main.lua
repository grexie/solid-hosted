function handle_request()
  local custom = getenv("GREETING")
  local name = http_query("name")
  local test_header = http_header("x-test-header")
  local body = http_body()

  local greeting = "Hello from Solid!"
  if custom ~= "" then
    greeting = custom
  elseif name ~= "" then
    greeting = "Hello, " .. name .. "!"
  end

  local out = greeting .. "\n"
  if test_header ~= "" then
    out = out .. "X-Test-Header: " .. test_header .. "\n"
  end
  if body ~= "" then
    out = out .. "Body: " .. body .. "\n"
  end
  return out
end
