pub fn handle_request() []const u8 {
    const custom = getenv("GREETING");
    if (custom != "") {
        return custom;
    }
    return "Hello from Solid!\n";
}
