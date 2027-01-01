with Ada.Text_IO; use Ada.Text_IO;

procedure Main is
   function Handle_Request return String is
      Custom : String := Getenv("GREETING");
   begin
      if Custom /= "" then
         return Custom;
      else
         return "Hello from Solid!";
      end if;
   end Handle_Request;
begin
   Put_Line(Handle_Request());
end Main;
