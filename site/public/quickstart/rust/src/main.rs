pub async fn handle_request() -> String {
    let custom = getenv("GREETING");
    if custom.len() > 0 {
        return custom + "\n";
    }
    "Hello from Solid!\n"
}
