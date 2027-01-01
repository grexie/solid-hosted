package main

func handleRequest() string {
	custom := getenv("GREETING")
	if len(custom) > 0 {
		return custom + "\n"
	}
	return "Hello from Solid!\n"
}
