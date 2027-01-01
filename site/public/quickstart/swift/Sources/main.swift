func handleRequest() async -> String {
    let custom = getenv("GREETING")
    let name = httpQuery("name")
    let testHeader = httpHeader("x-test-header")
    let body = httpBody()

    var greeting = "Hello from Solid!"
    if custom.count > 0 {
        greeting = custom
    } else if name.count > 0 {
        greeting = "Hello, " + name + "!"
    }

    var out = greeting + "\n"
    if testHeader.count > 0 {
        out = out + "X-Test-Header: " + testHeader + "\n"
    }
    if body.count > 0 {
        out = out + "Body: " + body + "\n"
    }
    return out
}
