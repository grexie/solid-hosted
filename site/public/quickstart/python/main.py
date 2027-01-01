async def handle_request() -> str:
    custom = getenv("GREETING")
    name = http_query("name")
    test_header = http_header("x-test-header")
    body = http_body()

    greeting = "Hello from Solid!"
    if len(custom) > 0:
        greeting = custom
    elif len(name) > 0:
        greeting = "Hello, " + name + "!"

    out = greeting + "\n"
    if len(test_header) > 0:
        out = out + "X-Test-Header: " + test_header + "\n"
    if len(body) > 0:
        out = out + "Body: " + body + "\n"
    return out
