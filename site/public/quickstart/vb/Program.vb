Module Program
    Function HandleRequest() As String
        Dim custom As String = getenv("GREETING")
        If custom <> "" Then
            Return custom
        End If
        Return "Hello from Solid!"
    End Function
End Module
