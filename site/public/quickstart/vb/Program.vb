Module Program
    Function HandleRequest() As String
        Dim custom As String = getenv("GREETING")
        Dim name As String = httpQuery("name")
        Dim testHeader As String = httpHeader("x-test-header")
        Dim body As String = httpBody()

        Dim greeting As String = "Hello from Solid!"
        If custom <> "" Then
            greeting = custom
        ElseIf name <> "" Then
            greeting = "Hello, " & name & "!"
        End If

        Dim output As String = greeting & Chr(10)
        If testHeader <> "" Then
            output = output & "X-Test-Header: " & testHeader & Chr(10)
        End If
        If body <> "" Then
            output = output & "Body: " & body & Chr(10)
        End If
        Return output
    End Function
End Module
