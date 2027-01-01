#include <string>

std::string handle_request() {
    std::string custom = getenv("GREETING");
    std::string name = http_query("name");
    std::string test_header = http_header("x-test-header");
    std::string body = http_body();

    std::string greeting = "Hello from Solid!";
    if (custom.length() > 0) {
        greeting = custom;
    } else if (name.length() > 0) {
        greeting = "Hello, " + name + "!";
    }

    std::string out = greeting + "\n";
    if (test_header.length() > 0) {
        out = out + "X-Test-Header: " + test_header + "\n";
    }
    if (body.length() > 0) {
        out = out + "Body: " + body + "\n";
    }
    return out;
}
