const char* handle_request() {
    const char* custom = getenv("GREETING");
    if (custom != "") {
        return custom + "\n";
    }
    return "Hello from Solid!\n";
}
