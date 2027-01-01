const char* handle_request() {
    const char* custom = getenv("GREETING");
    const char* name = http_query("name");
    const char* test_header = http_header("x-test-header");
    const char* body = http_body();

    const char* greeting = "Hello from Solid!";
    if (custom != "") {
        greeting = custom;
    } else if (name != "") {
        greeting = "Hello, " + name + "!";
    }

    const char* out = greeting + "\n";
    if (test_header != "") {
        out = out + "X-Test-Header: " + test_header + "\n";
    }
    if (body != "") {
        out = out + "Body: " + body + "\n";
    }
    return out;
}
