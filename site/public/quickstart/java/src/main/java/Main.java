public class Main {
    public static String handleRequest() {
        String custom = getenv("GREETING");
        if (custom.length() > 0) {
            return custom + "\n";
        }
        return "Hello from Solid!\n";
    }
}
