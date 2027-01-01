def handle_request
  custom = getenv("GREETING")
  name = http_query("name")
  test_header = http_header("x-test-header")
  body = http_body()

  greeting = "Hello from Solid!"
  if custom != ""
    greeting = custom
  elsif name != ""
    greeting = "Hello, " + name + "!"
  end

  out = greeting + "\n"
  if test_header != ""
    out = out + "X-Test-Header: " + test_header + "\n"
  end
  if body != ""
    out = out + "Body: " + body + "\n"
  end
  out
end
