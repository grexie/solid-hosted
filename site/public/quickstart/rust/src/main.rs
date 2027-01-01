pub async fn handle_request() -> String {
    let custom = getenv("GREETING");
    let name = http_query("name");
    let test_header = http_header("x-test-header");
    let body = http_body();

    let mut greeting = "Hello from Solid!";
    if custom.len() > 0 {
        greeting = custom;
    } else if name.len() > 0 {
        greeting = "Hello, " + name + "!";
    }

    let mut out = greeting + "\n";
    if test_header.len() > 0 {
        out = out + "X-Test-Header: " + test_header + "\n";
    }
    if body.len() > 0 {
        out = out + "Body: " + body + "\n";
    }
    out
}
