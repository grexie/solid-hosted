with Ada.Text_IO; use Ada.Text_IO;

procedure Main is
   function Handle_Request return String is
      Custom   : String := Getenv("GREETING");
      Name     : String := Http_Query("name");
      Hdr      : String := Http_Header("x-test-header");
      Body_Txt : String := Http_Body();
      Greeting : String := "Hello from Solid!";
      Output   : String := "";
   begin
      if Custom /= "" then
         Greeting := Custom;
      elsif Name /= "" then
         Greeting := "Hello, " & Name & "!";
      end if;

      Output := Greeting & Chr(10);
      if Hdr /= "" then
         Output := Output & "X-Test-Header: " & Hdr & Chr(10);
      end if;
      if Body_Txt /= "" then
         Output := Output & "Body: " & Body_Txt & Chr(10);
      end if;
      return Output;
   end Handle_Request;
begin
   Put_Line(Handle_Request());
end Main;
