package main

func handleRequest() string {
	custom := getenv("GREETING")
	name := httpQuery("name")
	testHeader := httpHeader("x-test-header")
	body := httpBody()

	greeting := "Hello from Solid!"
	if len(custom) > 0 {
		greeting = custom
	} else if len(name) > 0 {
		greeting = "Hello, " + name + "!"
	}

	out := greeting + "\n"
	if len(testHeader) > 0 {
		out = out + "X-Test-Header: " + testHeader + "\n"
	}
	if len(body) > 0 {
		out = out + "Body: " + body + "\n"
	}
	return out
}
