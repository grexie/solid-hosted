with Ada.Text_IO; use Ada.Text_IO;

procedure Main is
   function Handle_Request return String is
   begin
      return "Hello from Solid!";
   end Handle_Request;
begin
   Put_Line(Handle_Request());
end Main;
