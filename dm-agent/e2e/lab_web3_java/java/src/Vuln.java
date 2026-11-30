import java.sql.*; import java.io.*;
public class Vuln {
    // LAB: vulnerable a propósito
    public static ResultSet find(Connection c, String name) throws Exception {
        Statement s = c.createStatement();
        return s.executeQuery("SELECT * FROM users WHERE name='" + name + "'");   // SQLi
    }
    public static void run(String arg) throws Exception { Runtime.getRuntime().exec("ls " + arg); } // cmd injection
    public static void main(String[] a) throws Exception { if (a.length > 0) run(a[0]); }
}
