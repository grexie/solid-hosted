module app
  implicit none
contains
  function handle_request() result(resp)
    character(len=64) :: custom
    character(len=64) :: resp
    custom = getenv("GREETING")
    if (len(custom) > 0) then
      resp = custom
    else
      resp = "Hello from Solid!"
    end if
  end function handle_request
end module app

program main
  use app
  print *, handle_request()
end program main
