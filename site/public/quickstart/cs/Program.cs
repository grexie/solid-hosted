public class Program {
    public static async string HandleRequest() {
        var custom = getenv("GREETING");
        var name = httpQuery("name");
        var testHeader = httpHeader("x-test-header");
        var body = httpBody();

        var greeting = "Hello from Solid!";
        if (custom.Length > 0) {
            greeting = custom;
        } else if (name.Length > 0) {
            greeting = "Hello, " + name + "!";
        }

        var output = greeting + "\n";
        if (testHeader.Length > 0) {
            output = output + "X-Test-Header: " + testHeader + "\n";
        }
        if (body.Length > 0) {
            output = output + "Body: " + body + "\n";
        }
        return output;
    }
}
