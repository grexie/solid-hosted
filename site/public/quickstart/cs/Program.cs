public class Program {
    public static string HandleRequest() {
        var custom = getenv("GREETING");
        if (custom.Length > 0) {
            return custom + "\n";
        }
        return "Hello from Solid!\n";
    }
}
