public class Main {
    public static String handleRequest() {
        String custom = getenv("GREETING");
        String name = httpQuery("name");
        String testHeader = httpHeader("x-test-header");
        String body = httpBody();

        String greeting = "Hello from Solid!";
        if (custom.length() > 0) {
            greeting = custom;
        } else if (name.length() > 0) {
            greeting = "Hello, " + name + "!";
        }

        String out = greeting + "\n";
        if (testHeader.length() > 0) {
            out = out + "X-Test-Header: " + testHeader + "\n";
        }
        if (body.length() > 0) {
            out = out + "Body: " + body + "\n";
        }
        return out;
    }
}
