fun handleRequest(): String {
    val custom = getenv("GREETING")
    if (custom.length > 0) {
        return custom + "\n"
    }
    return "Hello from Solid!\n"
}
