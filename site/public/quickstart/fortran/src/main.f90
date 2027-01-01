module app
  implicit none
contains
  function handle_request() result(resp)
    character(len=64) :: resp
    resp = "Hello from Solid!"
  end function handle_request
end module app

program main
  use app
  print *, handle_request()
end program main
