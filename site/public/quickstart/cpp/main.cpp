#include <string>

std::string handle_request() {
    std::string custom = getenv("GREETING");
    if (custom.length() > 0) {
        return custom + "\n";
    }
    return "Hello from Solid!\n";
}
