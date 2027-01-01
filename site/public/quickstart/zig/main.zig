pub fn handle_request() []const u8 {
    const custom = getenv("GREETING");
    const name = http_query("name");
    const test_header = http_header("x-test-header");
    const body = http_body();

    var greeting = "Hello from Solid!";
    if (custom != "") {
        greeting = custom;
    } else if (name != "") {
        greeting = "Hello, " + name + "!";
    }

    var out = greeting + "\n";
    if (test_header != "") {
        out = out + "X-Test-Header: " + test_header + "\n";
    }
    if (body != "") {
        out = out + "Body: " + body + "\n";
    }
    return out;
}
