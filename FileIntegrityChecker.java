import java.io.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

public class FileIntegrityChecker {

    private static final String DATABASE_FILE = "hashes.txt";

    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);

        while (true) {
            System.out.println("\n================================");
            System.out.println(" FILE INTEGRITY CHECKER");
            System.out.println("================================");
            System.out.println("1. Generate and Save Hash");
            System.out.println("2. Verify File Integrity");
            System.out.println("3. View Stored Records");
            System.out.println("4. Exit");
            System.out.print("Enter Choice: ");

            int choice;

            try {
                choice = Integer.parseInt(sc.nextLine());
            } catch (Exception e) {
                System.out.println("Invalid Input!");
                continue;
            }

            switch (choice) {
                case 1:
                    generateAndStoreHash(sc);
                    break;

                case 2:
                    verifyFile(sc);
                    break;

                case 3:
                    viewRecords();
                    break;

                case 4:
                    System.out.println("Thank You!");
                    sc.close();
                    return;

                default:
                    System.out.println("Invalid Choice!");
            }
        }
    }

    private static void generateAndStoreHash(Scanner sc) {
        try {
            System.out.print("Enter File Path: ");
            String filePath = sc.nextLine();

            String hash = calculateSHA256(filePath);

            File file = new File(filePath);

            FileWriter fw = new FileWriter(DATABASE_FILE, true);
            fw.write(file.getName() + "|" + hash + "\n");
            fw.close();

            System.out.println("\nHash Generated Successfully!");
            System.out.println("SHA-256: " + hash);

        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }

    private static void verifyFile(Scanner sc) {
        try {
            System.out.print("Enter File Path: ");
            String filePath = sc.nextLine();

            File file = new File(filePath);

            if (!file.exists()) {
                System.out.println("File does not exist!");
                return;
            }

            String currentHash = calculateSHA256(filePath);
            String storedHash = getStoredHash(file.getName());

            if (storedHash == null) {
                System.out.println("No record found for this file.");
                return;
            }

            System.out.println("\nStored Hash : " + storedHash);
            System.out.println("Current Hash: " + currentHash);

            if (storedHash.equals(currentHash)) {
                System.out.println("\n✓ File Integrity Verified");
                System.out.println("File has not been modified.");
            } else {
                System.out.println("\n⚠ WARNING!");
                System.out.println("File has been modified.");
            }

        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }

    private static void viewRecords() {
        try {
            File db = new File(DATABASE_FILE);

            if (!db.exists()) {
                System.out.println("No records available.");
                return;
            }

            BufferedReader br = new BufferedReader(new FileReader(db));

            String line;

            System.out.println("\nStored File Records");
            System.out.println("-------------------------------------------");

            while ((line = br.readLine()) != null) {
                String[] parts = line.split("\\|");

                if (parts.length == 2) {
                    System.out.println("File : " + parts[0]);
                    System.out.println("Hash : " + parts[1]);
                    System.out.println("-------------------------------------------");
                }
            }

            br.close();

        } catch (Exception e) {
            System.out.println("Error reading records.");
        }
    }

    private static String getStoredHash(String fileName) throws IOException {

        File db = new File(DATABASE_FILE);

        if (!db.exists()) {
            return null;
        }

        BufferedReader br = new BufferedReader(new FileReader(db));

        String line;

        while ((line = br.readLine()) != null) {

            String[] parts = line.split("\\|");

            if (parts.length == 2 && parts[0].equals(fileName)) {
                br.close();
                return parts[1];
            }
        }

        br.close();
        return null;
    }

    private static String calculateSHA256(String filePath) throws Exception {

        byte[] fileBytes = Files.readAllBytes(Paths.get(filePath));

        MessageDigest digest = MessageDigest.getInstance("SHA-256");

        byte[] hashBytes = digest.digest(fileBytes);

        StringBuilder sb = new StringBuilder();

        for (byte b : hashBytes) {
            sb.append(String.format("%02x", b));
        }

        return sb.toString();
    }
}