       IDENTIFICATION DIVISION.
       PROGRAM-ID. SOLID-QUICKSTART-COBOL.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01 WS-GREETING PIC X(64) VALUE "".
       01 WS-NAME PIC X(64) VALUE "".
       01 WS-HDR PIC X(64) VALUE "".
       01 WS-BODY PIC X(128) VALUE "".
       PROCEDURE DIVISION.
       MAIN-ENTRY.
           PERFORM HANDLE-REQUEST.
           STOP RUN.
       HANDLE-REQUEST.
           MOVE FUNCTION GETENV("GREETING") TO WS-GREETING.
           MOVE FUNCTION HTTP-QUERY("name") TO WS-NAME.
           MOVE FUNCTION HTTP-HEADER("x-test-header") TO WS-HDR.
           MOVE FUNCTION HTTP-BODY() TO WS-BODY.
           IF WS-GREETING NOT = ""
               DISPLAY WS-GREETING
           ELSE
               IF WS-NAME NOT = ""
                   DISPLAY "Hello, " WS-NAME "!"
               ELSE
                   DISPLAY "Hello from Solid!"
               END-IF
           END-IF.
           IF WS-HDR NOT = ""
               DISPLAY "X-Test-Header: " WS-HDR
           END-IF.
           IF WS-BODY NOT = ""
               DISPLAY "Body: " WS-BODY
           END-IF.
