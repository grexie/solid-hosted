func handleRequest() -> String {
    let custom = getenv("GREETING")
    if custom.count > 0 {
        return custom + "\n"
    }
    return "Hello from Solid!\n"
}
