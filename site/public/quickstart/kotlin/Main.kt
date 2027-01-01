suspend fun handleRequest(): String {
    val custom = getenv("GREETING")
    val name = httpQuery("name")
    val testHeader = httpHeader("x-test-header")
    val body = httpBody()

    var greeting = "Hello from Solid!"
    if (custom.length > 0) {
        greeting = custom
    } else if (name.length > 0) {
        greeting = "Hello, " + name + "!"
    }

    var out = greeting + "\n"
    if (testHeader.length > 0) {
        out = out + "X-Test-Header: " + testHeader + "\n"
    }
    if (body.length > 0) {
        out = out + "Body: " + body + "\n"
    }
    return out
}
